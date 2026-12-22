# frozen_string_literal: true

require 'tmpdir'

# Used before Bundler as well as by the running service. Only a private,
# owner-controlled directory on the container tmpfs can receive request data.
module RuntimeDirectory
  extend self

  BUFFER_PATHS = {'client_body'=>'body', 'proxy'=>'proxy', 'fastcgi'=>'fastcgi', 'uwsgi'=>'uwsgi', 'scgi'=>'scgi'}.freeze
  TEMP_DIRECTIVE = /\b(?:client_body|proxy|fastcgi|uwsgi|scgi)_temp_path\b/i

  # NGINX starts a comment only at a token boundary. Consume quoted values
  # (which can span lines), escapes and unquoted words before the next '#'.
  NGINX_TOKEN = /#[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[{};]|(?:\\.|[^\s;{\\])+/m

  def without_comments(config)
    return config unless config.include?('#')
    config.gsub(NGINX_TOKEN) { |token| token.start_with?('#') ? '' : token }
  end

  # Warm starts must not revive an old per-location override or an NGINX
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
        abort 'Unsafe NGINX tmpfs directory' unless stat.directory? && stat.dev == device
      rescue Errno::ENOENT
        # NGINX creates missing subdirectories within the private root.
        next
      end
    end
    at_exit { FileUtils.remove_entry_secure(root) if File.directory?(root) }
    root
  end
end
