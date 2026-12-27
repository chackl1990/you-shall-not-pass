# frozen_string_literal: true

class Certificates::DNSRfc2136 < Certificates::NativeDNS
  LABEL = 'RFC 2136 (TCP, TSIG SHA256)'
  FIELDS = %w[zone key_name secret].freeze
  HOST = ''

  private

  def change(name, value, id)
    require 'dnsruby'
    require 'ipaddr'
    server = IPAddr.new(ENV.fetch('YSNP_DNS_RFC2136_SERVER')).to_s
    check(Certificates::NAME.match?(c(:key_name).delete_suffix('.')))
    update = Dnsruby::Update.new(zone+'.')
    id ? update.delete(name+'.','TXT',value) : update.add(name+'.','TXT',300,value)
    signer = Dnsruby::RR.create(name: c(:key_name),type: 'TSIG',ttl: 0,klass: 'ANY',
                                algorithm: 'hmac-sha256',fudge: 300,key: c(:secret),error: 0)
    resolver = Dnsruby::Resolver.new(nameserver: server,use_tcp: true,retry_times: 1,packet_timeout: 10,query_timeout: 15)
    begin
      resolver.dnssec = false
      resolver.tsig = signer
      reply = resolver.send_message(update)
      check(reply.verified? && reply.rcode == Dnsruby::RCode::NOERROR)
    ensure
      resolver.close
    end
  end
end

Certificates.register('rfc2136', Certificates::DNSRfc2136)
