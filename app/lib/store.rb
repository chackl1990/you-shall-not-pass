# frozen_string_literal: true

require 'fileutils'
require 'json'
require 'openssl'
require 'base64'
require 'securerandom'
require 'sequel'
require 'sqlite3'

module Store
  class << self
    attr_reader :db, :data, :stream_revision

    def setup(dir = ENV.fetch('DATA', '/data'))
      @db&.disconnect
      @stream_revision = Object.new
      @data = File.expand_path(dir)
      FileUtils.mkdir_p([data, "#{data}/run"], mode: 0o700)
      key_path = "#{data}/master.key"
      unless File.exist?(key_path)
        raise 'Missing master.key for existing installation' if File.exist?("#{data}/gate.sqlite")
        File.open(key_path, 'wx', 0o600) { |io| io.write(SecureRandom.random_bytes(32)) }
      end
      @key = File.binread(key_path)
      raise 'Invalid master.key' unless @key.bytesize == 32
      @db = Sequel.sqlite("#{data}/gate.sqlite", timeout: 5000, max_connections: 8)
      db.run('PRAGMA journal_mode=WAL')
      db.create_table?(:records) do
        primary_key :id
        String :kind, null: false
        String :payload, text: true, null: false
        Integer :updated, null: false
        index %i[kind id]
        index %i[kind updated]
      end
      save('settings', {'name'=>'Settings', 'timezone'=>ENV.fetch('TZ', 'Europe/Vienna'),
                        'global_ids'=>[], 'trusted_proxies'=>[]}) unless get('settings', 1)
      raise 'Invalid master key' unless decrypt(settings.fetch('check', encrypt('gate'))) == 'gate'
      save('settings', settings.merge('check'=>encrypt('gate'))) unless settings['check']
    end

    def settings
      get('settings', 1)
    end

    def all(kind)
      db[:records].where(kind: kind).order(:id).select_map(:payload).map { |s| JSON.parse(s) }
    end

    def recent(kind, limit = 500)
      db[:records].where(kind: kind).reverse_order(:id).limit(limit).select_map(:payload).map { |s| JSON.parse(s) }
    end

    def get(kind, id)
      return unless id
      s = db[:records].where(kind: kind, id: Integer(id)).get(:payload)
      JSON.parse(s) if s
    end

    def save(kind, hash)
      db.transaction(mode: :immediate) do
        table = db[:records]
        id = hash['id'] ? Integer(hash['id']) : table.insert(kind: kind, payload: '{}', updated: 0)
        record = hash.merge('id'=>id)
        count = table.where(kind: kind, id: id).update(payload: JSON.generate(record), updated: Time.now.to_i)
        raise ArgumentError, "Missing #{kind} record" unless count == 1
        streams_changed if kind == 'streams' || kind == 'settings'
        record
      end
    end

    def delete(kind, id)
      count = db[:records].where(kind: kind, id: Integer(id)).delete
      streams_changed if kind == 'streams' && count.positive?
      count
    end

    # The running management process owns the database. Publish only after
    # the outer transaction commits so a rollback never signals a change.
    def streams_changed
      db.after_commit { @stream_revision = Object.new }
    end
    private :streams_changed

    def encrypt(text)
      cipher = OpenSSL::Cipher.new('aes-256-gcm').encrypt
      cipher.key = @key
      iv = cipher.random_iv
      cipher.auth_data = 'NRG1'
      bytes = text.empty? ? cipher.final : cipher.update(text) + cipher.final
      Base64.strict_encode64(iv + cipher.auth_tag + bytes)
    end

    def decrypt(text)
      bytes = Base64.strict_decode64(text)
      cipher = OpenSSL::Cipher.new('aes-256-gcm').decrypt
      cipher.key = @key
      cipher.iv = bytes.byteslice(0, 12)
      cipher.auth_tag = bytes.byteslice(12, 16)
      cipher.auth_data = 'NRG1'
      body = bytes.byteslice(28..)
      (body.empty? ? cipher.final : cipher.update(body) + cipher.final).force_encoding('UTF-8')
    end
  end
end
