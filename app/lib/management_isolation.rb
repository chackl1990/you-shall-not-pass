# frozen_string_literal: true

require_relative 'isolation'
require_relative 'angie_isolation'

# Runs before loading gems, DNS extensions, opening the database or starting
# any application threads. A fresh management process gets one new profile.
module ManagementIsolation
  extend self
  # No EXEC, MAKE_CHAR, MAKE_BLOCK, MAKE_FIFO or MAKE_SYM in writable areas.
  WORK = Isolation::READ | Isolation::WRITE | Isolation::TRUNCATE |
         (1 << 4) | (1 << 5) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 13)
  SYSTEM = (AngieIsolation::SYSTEM + %w[/usr/local/lib /etc/ssl/certs
    /etc/ssl/cert.pem /etc/ysnp-update-signing.pub /usr/share/ca-certificates /etc/host.conf /etc/hostname
    /sys/fs/cgroup/cpu.stat /sys/fs/cgroup/memory.current /sys/fs/cgroup/memory.max]).uniq.freeze
  EXECUTABLES = %w[/lib64/ld-linux-x86-64.so.2 /lib/ld-linux-aarch64.so.1].freeze

  def paths(app, data, events)
    raise 'Unsafe application or data root' unless [app, data, events].all? { |dir| File.realpath(dir) == dir }
    paths = [[app, Isolation::READ], [data, WORK], [events, WORK],
             ['/dev/null', Isolation::READ_FILE | Isolation::WRITE | Isolation::TRUNCATE]]
    if ENV['YSNP_CONTAINER'] && (tmp = ENV['TMPDIR']) && tmp != '/tmp'
      raise 'Unexpected scratch directory' unless tmp.match?(%r{\A/tmp/management-[a-zA-Z0-9_-]+\z}) &&
                                              File.realpath(tmp) == tmp && File.owned?(tmp)
      paths << [tmp, WORK]
    end
    token = '/run/secrets/ysnp_github_token'
    paths << [token, Isolation::READ_FILE] if File.file?(token) && !File.symlink?(token)
    read = SYSTEM + [ENV.fetch('NPM_DIR', '/migration'),
                     ENV.fetch('YSNP_METRICS_TOKEN_FILE', '/run/secrets/metrics_token')]
    executables = EXECUTABLES + [RbConfig.ruby]
    # The manual upstream test uses the packaged client for HTTP/2 and QUIC.
    client = '/usr/bin/curl'
    executables << client if File.file?(client) && File.realpath(client) == client
    # The validation child inherits this profile. Its own Landlock rules
    # cannot grant execution of a binary denied by management.
    if ENV['YSNP_CONTAINER']
      executables << AngieIsolation::INSTALLED
      debug = AngieIsolation::DEBUG_BINARY
      executables << debug if File.file?(debug) && File.realpath(debug) == debug
      # A tested runtime can replace the active patch between two restarts.
      # Only the supervisor can populate this tree.
      paths << ['/opt/ysnp', Isolation::READ | Isolation::EXEC] if File.directory?('/opt/ysnp')
    else
      read += $LOAD_PATH + ENV.values_at('NGINX_HEADERS_MODULE', 'NGINX_STREAM_MODULE').compact
      executables << AngieIsolation.local_binary
    end
    read.each { |p| paths << [p, Isolation::READ] if p.start_with?('/') && File.exist?(p) }
    executables.compact.each { |p| paths << [p, Isolation::READ_FILE | Isolation::EXEC] if File.file?(p) }
    paths
  end

  def install!
    data = File.expand_path(ENV.fetch('DATA', '/data'))
    events = RuntimeDirectory.events
    Isolation.drop_caps!(:management) if ENV['YSNP_CONTAINER']
    if Isolation.available?
      Isolation.apply_profile!(:management, paths(File.expand_path('..', __dir__), data, events))
    else
      Isolation.report(:management, false)
    end
  end
end
