# frozen_string_literal: true

# Docker smoke runs this on stdin with all three live processes. Run the file
# from a checkout for isolated negative tests without signaling real services.
if $PROGRAM_NAME == '-'
  abort 'Native process check failed' unless system('/usr/local/bin/ysnp-healthcheck')
  abort 'Legacy process check failed' unless system('ruby', '--disable=all', '/app/bin/healthcheck')
  exit
end

require 'tmpdir'
load File.expand_path('../../app/bin/healthcheck', __dir__)
Dir.mktmpdir do |root|
  probe = "#{root}/probe"
  source = File.expand_path('../healthcheck.c', __dir__)
  system('cc', '-std=c11', '-static-pie', '-Os', '-Wall', '-Wextra', '-Werror',
         %(-DPROC_ROOT="#{root}"), source, '-o', probe, exception: true)
  process = lambda do |id, parent, state, *args|
    dir = "#{root}/#{id}"
    Dir.mkdir(dir) unless Dir.exist?(dir)
    File.write("#{dir}/stat", "#{id} (title ) space) #{state} #{parent} 1 1 1\n")
    File.binwrite("#{dir}/cmdline", args.join("\0") + "\0")
  end
  check = lambda do |expected|
    abort 'Wrong native health result' unless system(probe) == expected
    abort 'Wrong legacy health result' unless healthy_processes?(root) == expected
  end
  process.call(10, 1, 'S', '/usr/local/bin/ruby', '-rbundler/setup', 'bin/start')
  process.call(11, 10, 'S', '/usr/local/bin/ruby', '--disable=all', '/app/bin/portal')
  process.call(13, 12, 'S', 'nginx: worker process')
  check.call(false)
  process.call(12, 10, 'R', 'nginx: master process nginx -g daemon off;')
  check.call(true)
  process.call(11, 10, 'S', 'ruby', '/app/bin/portal-other')
  check.call(false)
  process.call(11, 99, 'S', 'ruby', '/app/bin/portal')
  check.call(false)
  %w[T t X Z].each do |state|
    process.call(11, 10, state, 'ruby', '/app/bin/portal')
    check.call(false)
  end
  process.call(11, 10, 'S', 'ruby', '/app/bin/portal')
  process.call(10, 1, 'Z', 'ruby', 'bin/start')
  check.call(false)
  process.call(10, 1, 'S', 'ruby', 'bin/start')
  File.unlink("#{root}/12/cmdline")
  check.call(false)
end
