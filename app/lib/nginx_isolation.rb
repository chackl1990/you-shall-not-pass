# frozen_string_literal: true

require 'rbconfig'
require_relative 'isolation'
require_relative 'runtime_directory'

# Executed once per NGINX launch or configuration test, before NGINX opens
# files or loads modules. Workers inherit the master's profile across HUP.
module NginxIsolation
  extend self
  REMOVE_DIR = 1 << 4
  REMOVE_FILE = 1 << 5
  MAKE_DIR = 1 << 7
  MAKE_REG = 1 << 8
  MAKE_SOCK = 1 << 9
  FILES = Isolation::READ | Isolation::WRITE | Isolation::TRUNCATE | REMOVE_FILE | MAKE_REG
  SYSTEM = (Isolation::NETWORK + %w[/etc/passwd /etc/group /etc/localtime /usr/share/zoneinfo
                                   /etc/ssl/openssl.cnf /dev/random /dev/urandom]).freeze
  INSTALLED = '/usr/sbin/nginx'
  ACTIVE = '/opt/ysnp/nginx/bin/nginx'
  CANDIDATE = '/opt/ysnp/nginx.next/bin/nginx'
  PATCH = %r{\A/opt/ysnp/nginx-[a-zA-Z0-9_-]+/bin/nginx\z}

  def command(data, binary = 'nginx', confirmation: nil)
    if ENV['YSNP_CONTAINER']
      # Never resolve NGINX via a writable gem bin directory.
      binary = File.executable?(ACTIVE) ? ACTIVE : INSTALLED if binary == 'nginx'
      # The patcher rotates nginx and nginx.next symlinks. Pin the target
      # for both the profile and exec and never allow arbitrary paths.
      raise 'Invalid NGINX executable' unless [INSTALLED, ACTIVE, CANDIDATE].include?(binary)
      selected = File.realpath(binary)
      raise 'Invalid NGINX executable' unless binary == INSTALLED ? selected == INSTALLED : PATCH.match?(selected)
      binary = selected
    elsif binary == 'nginx'
      binary = ENV.fetch('PATH').split(':').map { |dir| File.join(dir, 'nginx') }.find { |p| File.executable?(p) }
      raise Errno::ENOENT, 'NGINX executable' unless binary
    end
    env = ENV.to_h.slice('LANG', 'TZ', 'LD_LIBRARY_PATH', 'YSNP_CONTAINER')
    env.merge!(ENV.to_h.slice('RUBYLIB', 'NGINX_STREAM_MODULE', 'NGINX_HEADERS_MODULE')) unless ENV['YSNP_CONTAINER']
    env['YSNP_REQUIRE_ISOLATION'] = Isolation.available? ? '1' : '0'
    env['YSNP_NGINX_CONFIRM'] = confirmation.fileno.to_s if confirmation
    [env, RbConfig.ruby, '--disable=all', __FILE__, File.expand_path(data),
     (Isolation.available? ? RuntimeDirectory.events : ''), File.realpath(binary)]
  end

  def paths(data, events, binary)
    # Grant on stable parents so atomic replacements of nginx.conf and
    # certificate pairs remain readable on reload. Reject redirected roots.
    rules = []
    %w[nginx certificates/live acme/.well-known/acme-challenge].each do |name|
      path = File.join(data, name)
      # Missing roots must defer a warm start until setup has recreated
      # them. A running master cannot receive rules for paths added later.
      raise 'Unsafe NGINX input' unless File.directory?(path) && File.realpath(path) == path
      rules << [path, Isolation::READ]
    end
    runtime = RuntimeDirectory.nginx(data)
    [runtime, events].each do |path|
      raise 'Unsafe NGINX runtime path' unless File.realpath(path) == path && File.directory?(path)
    end
    rules << [runtime, FILES | MAKE_SOCK]
    rules << [events, FILES | MAKE_DIR | REMOVE_DIR]
    rules << [binary, Isolation::READ_FILE | Isolation::EXEC]
    rules << ['/dev/null', Isolation::READ_FILE | Isolation::WRITE | Isolation::TRUNCATE]
    SYSTEM.each { |p| rules << [p, Isolation::READ] if File.exist?(p) }
    %w[/lib64/ld-linux-x86-64.so.2 /lib/ld-linux-aarch64.so.1].each do |loader|
      rules << [loader, Isolation::READ_FILE | Isolation::EXEC] if File.file?(loader)
    end
    if binary.start_with?('/opt/ysnp/')
      rules << [File.join(File.dirname(binary, 2), 'ngx_http_headers_more_filter_module.so'), Isolation::READ_FILE]
    elsif !ENV['YSNP_CONTAINER']
      ENV.values_at('NGINX_STREAM_MODULE', 'NGINX_HEADERS_MODULE').compact.each do |mod|
        rules << [mod, Isolation::READ_FILE] if File.file?(mod)
      end
    end
    rules
  end

  def run(data, events, binary, *args)
    enabled = ENV.fetch('YSNP_REQUIRE_ISOLATION') == '1'
    Isolation.drop_caps!(:nginx) if ENV['YSNP_CONTAINER']
    Isolation.apply_profile!(:nginx, paths(data, events, binary)) if enabled
    if (fd = ENV['YSNP_NGINX_CONFIRM'])
      pipe = IO.for_fd(Integer(fd), 'w')
      pipe.close_on_exec = true
      pipe.syswrite(enabled ? '1' : '0')
    end
    env = ENV.to_h.slice('LANG', 'TZ')
    env['LD_LIBRARY_PATH'] = ENV['LD_LIBRARY_PATH'] unless ENV['YSNP_CONTAINER']
    exec(env, binary, *args, unsetenv_others: true)
  end
end

NginxIsolation.run(*ARGV) if $PROGRAM_NAME == __FILE__
