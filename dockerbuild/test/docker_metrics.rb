# frozen_string_literal: true

# Inside the disposable smoke container only. Never print scrape credentials.
require 'net/http'
require 'openssl'
require 'securerandom'

puts RUBY_DESCRIPTION
# Report only the memory figure from the disposable container.
management = false
Dir.glob('/proc/[0-9]*/cmdline').each do |cmd|
  begin
    args = File.binread(cmd).split("\0")
    if args.include?('bin/start') && args.include?('--disable=all')
      management = true
    end
    next unless args.include?('/app/bin/portal')
    rss = File.read(File.join(File.dirname(cmd), 'status'))[/^VmRSS:\s+(\d+)/, 1]
    puts "Portal RSS (KiB) #{rss}" if rss
  rescue Errno::ENOENT, Errno::EACCES, Errno::ESRCH
    next
  end
end

abort 'Management did not use --disable=all' unless management

path = ENV.fetch('YSNP_METRICS_TOKEN_FILE')
token = SecureRandom.hex(32)
http = Net::HTTP.new('127.0.0.1', Integer(ENV.fetch('NRG_ADMIN_PORT', 81)), nil)
http.use_ssl = true
# The isolated first boot uses a newly generated, self-signed certificate.
http.verify_mode = OpenSSL::SSL::VERIFY_NONE
http.open_timeout = http.read_timeout = 4
abort 'Anonymous scrape available' unless http.get('/metrics').code == '403'
File.open(path, 'wx', 0o600) { |io| io.puts token }
begin
  20.times do
    result = http.get('/metrics', 'Authorization'=>"Bearer #{token}")
    abort 'Unexpected metrics response' unless result.code == '200' && result.content_type == 'text/plain'
    if result.body.lines.include?("nginx_up 1\n") && result.body.lines.include?("youshallnotpass_access_log_up 1\n")
      abort 'Missing resource metrics' unless result.body.include?('youshallnotpass_nginx_rss_bytes ') &&
                                              result.body.include?('youshallnotpass_ruby_management_rss_bytes ') &&
                                              result.body.include?('youshallnotpass_ruby_public_rss_bytes ') &&
                                              result.body.include?('youshallnotpass_tcp_active ') &&
                                              result.body.include?('youshallnotpass_udp_active ')
      abort 'Access log on persistent volume' if File.exist?('/data/nginx/access.log')
      abort 'Missing RAM event file' if ENV['YSNP_CONTAINER'] && Dir.glob('/tmp/ysnp-*/access.log').empty?
      puts 'Private Nginx probe and authenticated service metrics passed'
      exit 0
    end
    sleep 1
  end
  abort 'Monitoring was not ready'
ensure
  File.unlink(path)
end
