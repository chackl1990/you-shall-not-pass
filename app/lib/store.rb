# frozen_string_literal: true

require 'fileutils'
require 'json'
require 'openssl'
require 'base64'
require 'securerandom'
require 'sequel'
require 'sqlite3'
require_relative 'log_files'
require_relative 'stream_control'

module Store
  class << self
    attr_reader :db, :data, :stream_control, :certificate_revision, :list_revision

    def setup(dir = ENV.fetch('DATA', '/data'))
      invalidate_acl
      @db&.disconnect
      @stream_control = StreamControl.new
      @certificate_revision = Object.new
      @list_revision = Object.new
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
      # Let the current writer finish in another Ruby thread while SQLite waits.
      @db = Sequel.sqlite("#{data}/gate.sqlite", max_connections: 8,
                          after_connect: ->(connection) { connection.busy_handler_timeout = 5000 })
      db.run('PRAGMA journal_mode=WAL')
      db.create_table?(:records) do
        primary_key :id
        String :kind, null: false
        String :payload, text: true, null: false
        Integer :updated, null: false
        index %i[kind id]
        index %i[kind updated]
      end
      # Reuse the hot query plans, never their results. Each decision
      # sees current policy and revocations, including in transactions.
      payloads = db[:records].select(:payload)
      # Always exhaust SQLite's cursor. A prepared :first can keep a WAL
      # snapshot open on this connection after another thread commits.
      @record = payloads.where(kind: :$kind, id: :$id).prepare(:select, :record_by_id)
      @records = payloads.where(kind: :$kind).order(:id).prepare(:select, :records_by_kind)
      # A service decision needs both records. Use two primary-key lookups
      # in one statement, keeping both inputs on the same SQLite snapshot.
      @service = db.from(Sequel.as(:records, :service))
        .join(Sequel.as(:records, :settings), id: 1, kind: 'settings')
        .where(Sequel[:service][:kind] => :$kind, Sequel[:service][:id] => :$id)
        .select(Sequel[:service][:payload].as(:resource), Sequel[:settings][:payload].as(:settings))
        .prepare(:select, :service_policy)
      save('settings', {'name'=>'Settings', 'timezone'=>ENV.fetch('TZ', 'Europe/Vienna'),
                        'global_ids'=>[], 'trusted_proxies'=>[], 'blocked_response'=>'444',
                        'monitoring_enabled'=>true}) unless get('settings', 1)
      raise 'Invalid master key' unless decrypt(settings.fetch('check', encrypt('gate'))) == 'gate'
      save('settings', settings.merge('check'=>encrypt('gate'))) unless settings['check']
      @monitoring_enabled = settings.fetch('monitoring_enabled', true)
      @native_metrics = settings.fetch('native_metrics', true)
      setup_metrics_key
    end

    # Used on the relay hot path. Publish only committed configuration.
    def monitoring? = @monitoring_enabled != false
    def native_metrics? = monitoring? && @native_metrics != false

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

    # Preserve references on upgrade and restore. Unsupported sources cannot
    # become local accounts or expose old connection details through the API.
    def decode_record(kind, payload)
      record = JSON.parse(payload)
      return record unless kind.to_s == 'user_lists' && record['type'] != 'local'
      record.slice('id','name').merge('enabled'=>false, 'type'=>'retired')
    end
    private :decode_record

    def all(kind)
      @records.call(kind:kind.to_s.encode(Encoding::UTF_8)).map { |row| decode_record(kind,row[:payload]) }
    end

    def recent(kind, limit = 500)
      db[:records].where(kind: kind).reverse_order(:id).limit(limit).select_map(:payload).map { |s| decode_record(kind,s) }
    end

    def get(kind, id)
      return unless id
      s = @record.call(kind:kind.to_s.encode(Encoding::UTF_8), id:Integer(id)).first&.fetch(:payload)
      decode_record(kind,s) if s
    end

    def service_policy(kind, id)
      row = @service.call(kind:kind.to_s.encode(Encoding::UTF_8), id:Integer(id)).first
      [JSON.parse(row[:resource]), JSON.parse(row[:settings])] if row
    end

    def save(kind, hash)
      db.transaction(mode: :immediate) do
        table = db[:records]
        id = hash['id'] ? Integer(hash['id']) : table.insert(kind: kind, payload: '{}', updated: 0)
        record = hash.merge('id'=>id)
        old = get(kind, id) if hash['id'] && %w[streams locks].include?(kind)
        changing_record(kind, old, record)
        count = table.where(kind: kind, id: id).update(payload: JSON.generate(record), updated: Time.now.to_i)
        raise ArgumentError, "Missing #{kind} record" unless count == 1
        if kind == 'audit'
          label = LogFiles.change_label(record['scope'])
          db.after_commit { LogFiles.change(record, label) }
        end
        if kind == 'settings'
          enabled = record.fetch('monitoring_enabled', true)
          native = record.fetch('native_metrics', true)
          db.after_commit { @monitoring_enabled, @native_metrics = enabled, native }
        end
        db.after_commit { @certificate_revision = Object.new } if kind == 'certificates'
        db.after_commit { @list_revision = Object.new } if kind == 'lists'
        record
      end
    end

    def delete(kind, id)
      db.transaction(mode: :immediate) do
        old = get(kind, id) if %w[streams locks].include?(kind)
        changing_record(kind, old, nil) if old || %w[lists user_lists members].include?(kind)
        count = db[:records].where(kind: kind, id: Integer(id)).delete
        db.after_commit { @certificate_revision = Object.new } if kind == 'certificates' && count.positive?
        db.after_commit { @list_revision = Object.new } if kind == 'lists' && count.positive?
        count
      end
    end

    # A generation is usable only after its SQL transaction commits. Remove
    # the marker before a write, including for Angie workers draining a reload.
    ACL_LOCK = Mutex.new
    def invalidate_acl
      ACL_LOCK.synchronize do
        begin
          File.unlink(@acl_marker) if @acl_marker
        rescue Errno::ENOENT
          # Missing already means Ruby must check the request.
        end
        @acl_marker = nil
      end
    end

    def publish_acl(marker)
      invalidate_acl
      ACL_LOCK.synchronize { @acl_marker = marker }
      db.after_commit(savepoint: true) do
        ACL_LOCK.synchronize do
          File.open(marker, 'wx', 0o600) {} if @acl_marker.equal?(marker)
        end
      rescue SystemCallError => e
        warn "Angie IP rules using Ruby (#{e.class})"
      end
    end

    attr_writer :acl_refresh

    def changing_record(kind, old, record)
      if %w[hosts lists settings].include?(kind) ||
         (kind == 'locks' && [old, record].compact.any? { |r| r['type'] == 'hard' })
        invalidate_acl
        # Standalone list and lock edits don't normally install a new config.
        # Coalesce the work after commit and keep Ruby authoritative until then.
        if @acl_refresh && kind != 'hosts'
          db.after_commit(savepoint: true) { @acl_refresh.call unless @acl_marker }
        end
      end
      case kind
      when 'streams'
        if old && old.fetch('enabled', true) && (!record || StreamControl.route(old) != StreamControl.route(record))
          stream_control.pause(db, old.fetch('id'))
        else
          db.after_commit(savepoint: true) { stream_control.publish }
        end
      when 'settings'
        db.after_commit(savepoint: true) { stream_control.publish }
      when 'lists', 'members', 'user_lists'
        stream_access_changed
      when 'locks'
        stream_access_changed if [old, record].compact.any? { |r| r['scope'].to_s.match?(/\A(?:global|streams:)/) }
      end
    end
    private :changing_record

    def stream_access_changed
      db.after_commit(savepoint: true) { stream_control.recheck }
    end

    def stream_revision = stream_control.revision
    def wake_relay = stream_control.wake
    def wait_for_streams(revision) = stream_control.wait(revision)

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
