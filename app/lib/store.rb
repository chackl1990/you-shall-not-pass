# frozen_string_literal: true

require 'fileutils'
require 'json'
require 'openssl'
require 'base64'
require 'securerandom'
require 'sequel'
require 'sqlite3'
require_relative 'log_files'

module Store
  class << self
    attr_reader :db, :data, :stream_revision, :certificate_revision, :list_revision

    def setup(dir = ENV.fetch('DATA', '/data'))
      @db&.disconnect
      @stream_revision = Object.new
      @certificate_revision = Object.new
      @list_revision = Object.new
      @stream_wake = Queue.new
      @data = File.expand_path(dir)
      @monitoring_enabled = true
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
      # Reuse the two hot query plans, never their results. Each decision
      # sees current policy and revocations, including in transactions.
      payloads = db[:records].select(:payload)
      # Always exhaust SQLite's cursor. A prepared :first can keep a WAL
      # snapshot open on this connection after another thread commits.
      @record = payloads.where(kind: :$kind, id: :$id).prepare(:select, :record_by_id)
      @records = payloads.where(kind: :$kind).order(:id).prepare(:select, :records_by_kind)
      save('settings', {'name'=>'Settings', 'timezone'=>ENV.fetch('TZ', 'Europe/Vienna'),
                        'global_ids'=>[], 'trusted_proxies'=>[], 'monitoring_enabled'=>true}) unless get('settings', 1)
      raise 'Invalid master key' unless decrypt(settings.fetch('check', encrypt('gate'))) == 'gate'
      save('settings', settings.merge('check'=>encrypt('gate'))) unless settings['check']
      @monitoring_enabled = settings.fetch('monitoring_enabled', true)
      setup_metrics_key
    end

    # Used on the relay hot path. Publish only committed configuration.
    def monitoring? = @monitoring_enabled != false

    # Keep the scrape credential separate from editable settings, service
    # revisions and API records. Cache only the encrypted value.
    def setup_metrics_key
      db.create_table?(:metrics_auth) do
        Integer :id, primary_key: true
        String :encrypted_key, null: false
        Integer :required, null: false
      end
      policy = db[:metrics_auth].where(id: 1).first
      unless policy
        db[:metrics_auth].insert_conflict.insert(id: 1, encrypted_key: encrypt(SecureRandom.urlsafe_base64(32)), required: 1)
        policy = db[:metrics_auth].where(id: 1).first
      end
      @encrypted_metrics_key = policy.fetch(:encrypted_key)
      @metrics_key_required = policy.fetch(:required) != 0
    end
    private :setup_metrics_key

    def metrics_key_required? = @metrics_key_required != false

    def metrics_key
      decrypt(@encrypted_metrics_key)
    rescue ArgumentError, TypeError, OpenSSL::Cipher::CipherError
      nil
    end

    def require_metrics_key(required)
      raise ArgumentError unless [true, false].include?(required)
      raise ArgumentError unless db[:metrics_auth].where(id: 1).update(required: required ? 1 : 0) == 1
      db.after_commit { @metrics_key_required = required }
    end

    def settings
      get('settings', 1)
    end

    def all(kind)
      @records.call(kind:kind.to_s.encode(Encoding::UTF_8)).map { |row| JSON.parse(row[:payload]) }
    end

    def recent(kind, limit = 500)
      db[:records].where(kind: kind).reverse_order(:id).limit(limit).select_map(:payload).map { |s| JSON.parse(s) }
    end

    def get(kind, id)
      return unless id
      s = @record.call(kind:kind.to_s.encode(Encoding::UTF_8), id:Integer(id)).first&.fetch(:payload)
      JSON.parse(s) if s
    end

    def save(kind, hash)
      db.transaction(mode: :immediate) do
        table = db[:records]
        id = hash['id'] ? Integer(hash['id']) : table.insert(kind: kind, payload: '{}', updated: 0)
        record = hash.merge('id'=>id)
        count = table.where(kind: kind, id: id).update(payload: JSON.generate(record), updated: Time.now.to_i)
        raise ArgumentError, "Missing #{kind} record" unless count == 1
        if kind == 'audit'
          label = LogFiles.change_label(record['scope'])
          db.after_commit { LogFiles.change(record, label) }
        end
        if kind == 'settings'
          enabled = record.fetch('monitoring_enabled', true)
          db.after_commit { @monitoring_enabled = enabled }
        end
        db.after_commit { @certificate_revision = Object.new } if kind == 'certificates'
        db.after_commit { @list_revision = Object.new } if kind == 'lists'
        streams_changed if kind == 'streams' || kind == 'settings'
        record
      end
    end

    def delete(kind, id)
      count = db[:records].where(kind: kind, id: Integer(id)).delete
      db.after_commit { @certificate_revision = Object.new } if kind == 'certificates' && count.positive?
      db.after_commit { @list_revision = Object.new } if kind == 'lists' && count.positive?
      streams_changed if kind == 'streams' && count.positive?
      count
    end

    # The running management process owns the database. Publish only after
    # the outer transaction commits so a rollback never signals a change.
    # One relay owns all listeners. A queued notification also covers a
    # commit or shutdown between checking the revision and going to sleep.
    attr_writer :relay_notification

    def wake_relay
      @stream_wake << true if @stream_wake.empty?
      # A full pipe already has a pending configuration notification.
      @relay_notification&.write_nonblock('.', exception: false)
    rescue IOError, Errno::EPIPE
      # The supervisor is already replacing or stopping this child.
      nil
    end

    def wait_for_streams(revision)
      @stream_wake.pop if revision.equal?(@stream_revision)
    end

    def streams_changed
      db.after_commit do
        @stream_revision = Object.new
        wake_relay
      end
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
