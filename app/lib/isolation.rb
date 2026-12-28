# frozen_string_literal: true

# Used before RubyGems starts. No gems, subprocess tools or writable
# application libraries are needed to select the boot policy.
module Isolation
  extend self
  MODES = {'protected'=>'Protected', 'strict'=>'Strict', 'compatibility'=>'Compatibility'}.freeze
  DEFAULT = 'protected'
  # Linux UAPI on x86_64 and aarch64. ABI 3 also handles truncate(2).
  CREATE = 444
  ADD = 445
  RESTRICT = 446
  PRCTL = case RUBY_PLATFORM
          when /x86_64-linux/ then 157
          when /aarch64-linux/ then 167
          end
  READ_FILE = 1 << 2
  READ_DIR = 1 << 3
  READ = READ_FILE | READ_DIR
  EXEC = 1
  WRITE = 2
  TRUNCATE = 1 << 14
  FS_MASK = (1 << 15) - 1
  O_PATH = 0x200000
  NETWORK = %w[/etc/hosts /etc/resolv.conf /etc/nsswitch.conf /etc/host.conf /etc/gai.conf
               /etc/services /etc/protocols /etc/ld.so.cache /usr/lib /lib /lib64].freeze

  def mode_path
    File.join(ENV.fetch('DATA', '/data'), '.landlock-mode')
  end

  def configured(path = mode_path)
    mode = File.open(path, File::RDONLY | File::NOFOLLOW) { |io| io.read(32).to_s.strip }
    validate(mode)
  rescue Errno::ENOENT
    DEFAULT
  end

  def validate(mode)
    raise ArgumentError, 'Invalid Landlock mode.' unless MODES.key?(mode)
    mode
  end

  def save(mode, directory)
    validate(mode)
    path = File.join(directory, '.landlock-mode')
    temp = "#{path}.new-#{Process.pid}-#{Thread.current.object_id}"
    opened = false
    File.open(temp, File::CREAT | File::WRONLY | File::EXCL, 0o600) do |io|
      opened = true
      io.write(mode)
    end
    File.rename(temp, path)
    @requested = mode
  ensure
    File.unlink(temp) if opened && File.file?(temp)
  end

  def overridden? = !ENV['YSNP_LANDLOCK_MODE'].to_s.empty?
  def mode = @mode || DEFAULT
  def requested = @requested || mode
  def pending? = !overridden? && requested != mode
  def available? = !!@available
  def abi = @abi.to_i
  def reason = @reason
  def blocked? = !available? && mode != 'compatibility'
  def states = (@states ||= {})
  def report(component, state) = states[component] = state

  def installer_env
    ENV.to_h.slice('LANG', 'LD_LIBRARY_PATH', 'PATH', 'GEM_HOME', 'BUNDLE_SILENCE_ROOT_WARNING').merge(
      'YSNP_LANDLOCK_MODE'=>mode, 'YSNP_REQUIRE_ISOLATION'=>(available? ? '1' : '0')
    )
  end

  def kernel_abi
    return 0 unless PRCTL
    syscall(CREATE, 0, 0, 1)
  rescue SystemCallError, NotImplementedError
    0
  end

  # Kernel#syscall treats String arguments as NUL-terminated C strings.
  # pack("p") keeps the backing storage alive for the synchronous call.
  def with_struct(bytes)
    pointer = [bytes].pack('p')
    yield pointer.unpack1('J')
  ensure
    pointer&.clear
  end

  def add(fd, path, rights)
    File.open(path, O_PATH) do |file|
      rights &= ~READ_DIR unless file.stat.directory?
      with_struct([rights, file.fileno].pack('Q!i!')) { |ptr| syscall(ADD, fd, 1, ptr, 0) }
    end
  end

  def rules(profile, home)
    case profile
    when :public, :probe
      # No further path opens are required after the public assets load.
    when :relay
      NETWORK.each { |p| yield p, READ if File.exist?(p) }
    when :gems
      raise 'Unexpected gem directory' unless home == File.realpath(home)
      seed = '/opt/ysnp/gems'
      yield seed, READ if File.directory?(seed) && File.realpath(seed) == seed
      app = File.dirname(home)
      %w[Gemfile Gemfile.lock lib bin/prepare-gems].each do |name|
        path = File.join(app, name)
        raise 'Invalid gem validation path' unless File.realpath(path) == path
        yield path, READ
      end
      (NETWORK + %w[/usr /bin /sbin /opt/ysnp/ruby /etc/ssl/certs /etc/ssl/openssl.cnf
                    /etc/localtime /dev/urandom /dev/random /etc/passwd /etc/group]).uniq.each do |p|
        yield p, READ | EXEC if File.exist?(p)
      end
      yield '/dev/null', READ_FILE | WRITE | TRUNCATE
      # No device nodes, named pipes or Unix socket creation.
      yield home, FS_MASK & ~((1 << 6) | (1 << 9) | (1 << 10) | (1 << 11))
    else raise ArgumentError
    end
  end

  # Children may only relinquish capabilities. no_new_privs prevents a
  # subsequent exec as uid 0 from recovering the parent's permitted set.
  # Keep DAC_OVERRIDE for a manager serving a bind owned by another UID.
  CAP_MASKS = {angie: (1 << 10) | (1 << 6), management: (1 << 10) | (1 << 1),
               relay: 1 << 10, public: 0, updater: 0, gems: 0}.freeze

  def bind_override?(role)
    roots = case role
            when :angie then %w[/data /data/nginx /data/nginx-run /data/certificates /data/certificates/live]
            when :updater, :gems then %w[/app /app/gems]
            else return false
            end
    # Retain this capability only for externally owned mounts. Never change
    # bind ownership or permissions to make a subprocess start.
    roots.any? { |root| File.directory?(root) && !File.owned?(root) }
  end

  def drop_caps!(role)
    mask = CAP_MASKS.fetch(role)
    mask |= (1 << 1) if Process.euid.zero? && bind_override?(role)
    return false unless PRCTL
    get, set = PRCTL == 157 ? [125, 126] : [90, 91]
    # Linux capability v3, pid=0, two sets of effective/permitted/inheritable.
    syscall(PRCTL, 38, 1, 0, 0, 0)
    with_struct([0x20080522, 0].pack('L2')) do |header|
      data = "\0" * 24
      with_struct(data) { |ptr| syscall(get, header, ptr) }
      effective, permitted = data.unpack('L2')
      reduced = [mask & effective, mask & permitted, 0, 0, 0, 0].pack('L6')
      with_struct(reduced) { |ptr| syscall(set, header, ptr) }
    end
    true
  end

  def restrict!(profile, home = nil)
    paths = []
    rules(profile, home) { |path, rights| paths << [path, rights] }
    apply_profile!(profile, paths)
  end

  def apply_profile!(profile, paths)
    version = kernel_abi
    raise 'Landlock ABI 3 or newer required' if version < 3
    mask = FS_MASK
    mask |= (1 << 15) if version >= 5 # device ioctls
    fd = with_struct([mask].pack('Q!')) { |ptr| syscall(CREATE, ptr, 8, 0) }
    begin
      paths.each { |path, rights| add(fd, path, rights) }
      syscall(PRCTL, 38, 1, 0, 0, 0) # PR_SET_NO_NEW_PRIVS
      syscall(RESTRICT, fd, version >= 8 ? (1 << 3) : 0)
    ensure
      IO.for_fd(fd).close
    end
    begin
      File.open('/proc/self/status', 'r', &:close)
      raise 'Landlock did not deny a restricted file'
    rescue Errno::EACCES
      report(profile, true)
    end
  end

  # Verify enforcement in a disposable process before starting even a
  # previously configured Angie master. Management installs its own profile in the child.
  def start!(inherited: ENV['YSNP_MASTER_PID'] || ENV['YSNP_REQUIRE_ISOLATION'])
    @requested = overridden? ? validate(ENV['YSNP_LANDLOCK_MODE']) : configured
    # A Ruby-only re-exec must leave the Docker restart requirement intact.
    @mode = inherited && ENV['YSNP_BOOT_POLICY'] ? validate(ENV['YSNP_BOOT_POLICY']) : @requested
    @abi = kernel_abi
    @available = false
    @reason = nil
    if abi >= 3
      pid = fork do
        begin
          restrict!(:probe)
          exit! 0
        rescue StandardError, NotImplementedError
          exit! 1
        end
      end
      @available = Process.wait2(pid).last.success?
    end
    return true if available?
    @reason = abi.zero? ? 'Kernel or container policy does not expose Landlock.' :
      (abi < 3 ? 'Landlock ABI 3 or newer is required.' : 'Landlock enforcement test failed.')
    abort "#{reason} Strict mode prevents startup." if mode == 'strict'
    warn "#{reason} #{blocked? ? 'Gem installation is blocked.' : 'Compatibility mode permits unisolated installation.'}"
    false
  end
end
