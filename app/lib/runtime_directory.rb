# frozen_string_literal: true

require 'tmpdir'

# Used before Bundler as well as by the running service. Only a private,
# owner-controlled directory on the container tmpfs can receive request data.
module RuntimeDirectory
  extend self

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
    at_exit { FileUtils.remove_entry_secure(root) if File.directory?(root) }
    root
  end
end
