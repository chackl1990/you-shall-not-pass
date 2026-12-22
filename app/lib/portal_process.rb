# frozen_string_literal: true

require_relative 'gem_paths'
require 'rbconfig'
require_relative 'logbook'

# A single bounded exchange per HTML page. Checks, API calls, static assets
# and stream heartbeats never queue behind rendering.
class PortalProcess
  attr_reader :pid
  class Unavailable < IOError; end

  # Embedded Rack callers use the same process boundary as bin/start.
  START = Mutex.new
  def self.default
    START.synchronize do
      @default ||= new.tap { |worker| at_exit { worker.stop } }
    end
  end

  def initialize
    @mutex = Mutex.new
    launch
  end

  # Only the management supervisor replaces a renderer. Requests never retry
  # an exchange or consume a response left over from an earlier process.
  def recover(now: Process.clock_gettime(Process::CLOCK_MONOTONIC))
    return if alive? || (@retry_at && now < @retry_at)
    @mutex.synchronize do
      return if alive?
      repeated = @last_attempt && now - @last_attempt < 120
      @delay = repeated ? [@delay * 2, 60].min : 5
      @last_attempt = now
      @retry_at = now + @delay
      stop
      launch
      @pid
    end
  rescue StandardError => e
    Logbook.management "Ruby-Public restart failed (#{e.class}). Retrying after a delay."
    nil
  end

  def launch
    input, @send = IO.pipe
    @receive, output = IO.pipe
    @send.timeout = @receive.timeout = 15
    env = {'LANG'=>'C.UTF-8'}
    # Local source builds may use a relocatable Ruby installation.
    if !ENV['YSNP_CONTAINER']
      env.merge!(ENV.to_h.slice('RUBYLIB', 'LD_LIBRARY_PATH'))
    elsif RbConfig.ruby.start_with?('/opt/ysnp/ruby')
      # Only the interpreter's own library path crosses into the renderer.
      env['LD_LIBRARY_PATH'] = File.expand_path('../lib', File.dirname(RbConfig.ruby))
    end
    # Ruby 4 ships Fiddle as a bundled gem. Pass just its Ruby and native
    # library directories, leaving RubyGems and Bundler disabled in the child.
    args = [RbConfig.ruby, '--disable=all']
    GemPaths.child('fiddle').each { |dir| args.push('-I', dir) }
    args << File.expand_path('../bin/portal', __dir__)
    args << '--emulated-smoke' if ARGV == ['--emulated-smoke'] && RUBY_PLATFORM.start_with?('aarch64')
    @pid = Process.spawn(env, *args, unsetenv_others: true, close_others: true,
                        rlimit_stack: [1_048_576, 1_048_576],
                        in: input, out: output, err: File::NULL, chdir: '/')
    input.close
    output.close
    @wait = Process.detach(@pid)
    raise 'Portal startup failed' unless @receive.gets(12) == "ready\n"
    @send.timeout = @receive.timeout = 3
    Logbook.event('ruby_public', "Renderer ready · PID #{@pid}")
  rescue StandardError
    input&.close
    output&.close
    stop
    raise
  end

  private :launch

  def alive? = @wait&.alive? && !@receive.closed?

  def stop
    @send&.close
    @receive&.close
    return unless @wait && !@wait.join(1)
    Process.kill('KILL', @pid)
    @wait.join
  rescue Errno::ESRCH
    nil
  end

  def healthy?
    exchange("health\n") do
      case @receive.read(1)
      when '1' then true
      when '0' then false
      else raise IOError
      end
    end
  rescue IOError, SystemCallError
    false
  end

  def page(name, stage, flags)
    html = exchange("#{name} #{stage} #{flags}\n") do
      size = @receive.read(4)&.unpack1('N')
      next nil if size == 0 # Complete error frame. The channel is still synchronized.
      raise IOError unless size && size.between?(1, 32_768)
      html = @receive.read(size)
      raise IOError unless html && html.bytesize == size
      html.force_encoding('UTF-8')
    end
    html || raise(IOError)
  rescue IOError, SystemCallError
    raise Unavailable
  end

  private

  def exchange(request)
    @mutex.synchronize do
      raise IOError unless alive?
      begin
        @send.write(request)
        yield
      rescue StandardError
        Logbook.event('ruby_public', 'Renderer communication failed')
        @receive.close # Never reuse a desynchronized response stream.
        raise
      end
    end
  end
end

module PortalResponse
  def portal_html(name)
    stage = name == 'auth' ? @stage.to_s : '-'
    account = current_user if stage == 'account'
    flags = {
      s: stage == 'login' && @scope.start_with?('streams:'), b: stage == 'change' && basic_host?,
      l: account && local_password?(account),
      t: account && !account['totp_secret'].to_s.empty?, o: stage == 'login' && @resource['login'] == 'totp',
      e: @auth_error, c: name == 'stream' && @resource['tcp'], u: name == 'stream' && @resource['udp'], q: @qr
    }.select { |_, enabled| enabled }.keys.join
    html = (@portal || PortalProcess.default).page(name, stage, flags)
    Logbook.event('ruby_public', "Rendered #{name} page")
    # Substitute once, after IPC. Never interpret returned HTML as Ruby.
    values = {'csrf'=>@csrf, 'title'=>@auth_title, 'error'=>@auth_error, 'username'=>account&.fetch('username'),
              'secret'=>@secret, 'continue'=>@continue_path, 'ip'=>@ip, 'name'=>@resource['name'],
              'port'=>@resource['incoming_port'], 'timeout'=>@resource.fetch('timeout',30)}
    html.gsub(/@@([a-z]+)@@/) do
      case (key = Regexp.last_match(1))
      when 'qr' then @qr.to_s
      when 'codes' then Array(@recovery).map { |code| h(code) }.join('</li><li class="text-break">')
      else h(values.fetch(key))
      end
    end
  end
end
