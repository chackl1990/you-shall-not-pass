# frozen_string_literal: true

# Test response handling separately from Docker's live three-process check.
require 'socket'
require 'tmpdir'

probe = '/usr/local/bin/ysnp-healthcheck'
Dir.mktmpdir do |data|
  env = { 'DATA' => data }
  Dir.mkdir("#{data}/nginx")
  abort 'Missing socket accepted' if system(env, probe)
  UNIXServer.open("#{data}/nginx/status.sock") do |server|
    {
      "HTTP/1.0 204 No Content\r\n\r\n" => true,
      "HTTP/1.1 204 No Content\r\n\r\n" => true,
      "HTTP/1.1 200 OK\r\n\r\n" => false,
      "HTTP/1.1 503 Service Unavailable\r\n\r\n" => false,
      "HTTP/1.1 2040\r\n\r\n" => false,
      "HTTP/1.1 204" => false
    }.each do |response, expected|
      pid = spawn(env, probe)
      begin
        abort 'No probe connection' unless IO.select([server], nil, nil, 5)
        server.accept.tap do |peer|
          peer.timeout = 3
          abort 'Unexpected probe request' unless peer.gets("\r\n\r\n", 128) == "GET /health HTTP/1.0\r\nConnection: close\r\n\r\n"
          peer.write(response)
        ensure
          peer.close
        end
      ensure
        status = Process.wait2(pid).last
      end
      abort 'Unexpected probe exit status' unless status.exitstatus == (expected ? 0 : 1)
    end
  end
end
