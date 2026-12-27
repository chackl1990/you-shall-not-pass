# frozen_string_literal: true

require 'tmpdir'
require 'fileutils'

# Used before Bundler as well as by the running service. Only a private,
# owner-controlled directory on the container tmpfs can receive request data.
module RuntimeDirectory
  extend self

  BUFFER_PATHS = {'client_body'=>'body', 'proxy'=>'proxy', 'fastcgi'=>'fastcgi', 'uwsgi'=>'uwsgi', 'scgi'=>'scgi'}.freeze
  TLS_SNI_LOG = ['error_log', 'stderr', 'debug', 'format=json', '"filter=message:SSL server name:"'].freeze
  TLS_FILTERED_LOG = ['error_log', 'stderr', 'info', '"filter=message:handshake rejected"'].freeze
  TEMP_DIRECTIVE = /\b(?:client_body|proxy|fastcgi|uwsgi|scgi)_temp_path\b/i

  # PID files and Unix listener names have to be created and removed by
  # Angie. Do not grant those permissions in the configuration directory.
  def nginx(data)
    File.join(data, 'nginx-run')
  end

  def prepare_nginx(data)
    path = nginx(data)
    FileUtils.mkdir_p(path, mode: 0o700)
    raise 'Unsafe Angie runtime directory' unless File.realpath(path) == File.expand_path(path)
    path
  end

  # Angie starts a comment only at a token boundary. Consume quoted values
  # (which can span lines), escapes and unquoted words before the next '#'.
  NGINX_TOKEN = /#[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[{};]|(?:\\.|[^\s;{\\])+/m

  def without_comments(config)
    return config unless config.include?('#')
    config.gsub(NGINX_TOKEN) { |token| token.start_with?('#') ? '' : token }
  end

  # Warm starts must not revive an old per-location override or an Angie
  # default directory outside the managed tmpfs.
  def managed_buffers?(config, root)
    seen = {}
    without_comments(config).each_line do |line|
      next unless TEMP_DIRECTIVE.match?(line)
      content = line.strip
      name = content.split('_temp_path', 2).first
      path = BUFFER_PATHS[name]
      return false unless path && !seen[name] && content == "#{name}_temp_path #{root}/#{path};"
      seen[name] = true
    end
    seen.size == BUFFER_PATHS.size
  end

  # A private status server always has access_log off, even when monitoring
  # is on. Require an explicit policy on http itself before a warm start.
  def managed_logs?(config, root, runtime, monitoring: nil)
    scope = []
    words = []
    pid = errors = access = nil
    config.scan(NGINX_TOKEN) do |token|
      next if token.start_with?('#')
      case token
      when '{' then scope << words.first
      when '}' then scope.pop
      when ';'
        case words.first.to_s.delete(%q{"'})
        when /\Aacme(?:_[a-z0-9_]+)?\z/i
          # Ruby owns certificate issuance and renewal. No native ACME warm start.
          return false
        when 'include'
          # An external snippet could change a destination since validation.
          return false
        when 'pid'
          pid = scope.empty? && words == ['pid', "#{runtime}/nginx.pid"]
        when 'error_log'
          if scope.empty?
            return false unless errors.nil? && words[0, 2] == %w[error_log stderr] &&
                                words.size == 3 && %w[warn emerg].include?(words.last)
            errors = words.last == 'warn'
          elsif scope == %w[http server] && [%w[error_log stderr info], %w[error_log stderr warn], TLS_FILTERED_LOG, TLS_SNI_LOG].include?(words)
            return false unless errors
          else
            return false unless words == %w[error_log /dev/null emerg]
          end
        when 'access_log'
          if scope == ['http']
            return false unless access.nil?
            access = words != %w[access_log off]
            if access
              return false unless words[0, 3] == ['access_log', "#{root}/access.log", 'safe'] &&
                                  [%w[if=$event_needed], %w[buffer=32k flush=500ms if=$event_needed]].include?(words.drop(3))
            end
          else
            return false unless words == %w[access_log off]
          end
        end
      else
        words << token
        next
      end
      words.clear
    end
    pid && !access.nil? && errors == access && (monitoring.nil? || monitoring == access)
  end

  # The supervisor owns this directory for the lifetime of the Angie
  # master, including Ruby restarts. Never delete it from a web child.
  def inherit(root)
    parent = ENV['YSNP_CONTAINER'] ? '/tmp' : Dir.tmpdir
    raise 'Invalid event directory' unless root && File.dirname(root) == parent &&
      File.basename(root).match?(/\Aysnp-[a-zA-Z0-9_-]+\z/) && File.realpath(root) == root &&
      File.directory?(root) && File.owned?(root) && (File.stat(root).mode & 0o077).zero?
    @events = root
  end

  def events
    @events ||= prepare
  end

  def prepare
    if ENV['YSNP_CONTAINER']
      memory = File.foreach('/proc/self/mountinfo').any? do |line|
        line.split(' ',6)[4] == '/tmp' && line.include?(' - tmpfs ')
      end
      abort 'Mount /tmp as tmpfs before starting the container' unless memory
    end
    parent = ENV['YSNP_CONTAINER'] ? '/tmp' : Dir.tmpdir
    # Match the generated paths of the last successful boot, even on a
    # fresh tmpfs. Never create an arbitrary path from an old configuration.
    config = File.join(ENV.fetch('DATA','/data'), 'nginx/nginx.conf')
    saved = File.read(config)[%r{^\s*client_body_temp_path (\S+)/body;}, 1] if File.file?(config)
    if saved && File.dirname(saved) == parent && File.basename(saved).match?(/\Aysnp-[a-zA-Z0-9_-]+\z/)
      begin
        Dir.mkdir(saved, 0o700)
      rescue Errno::EEXIST
        stat = File.lstat(saved)
        abort 'Unsafe request buffer directory' unless stat.directory? && stat.owned? && (stat.mode & 0o077).zero?
      end
      root = saved
    else
      root = Dir.mktmpdir('ysnp-', parent)
    end
    if ENV['YSNP_CONTAINER']
      device = File.stat('/tmp').dev
      [root, *BUFFER_PATHS.values.map { |child| File.join(root, child) }].each do |path|
        stat = File.lstat(path)
        abort 'Unsafe Angie tmpfs directory' unless stat.directory? && stat.dev == device
      rescue Errno::ENOENT
        # Angie creates missing subdirectories within the private root.
        next
      end
    end
    at_exit { FileUtils.remove_entry_secure(root) if File.directory?(root) }
    root
  end
end
