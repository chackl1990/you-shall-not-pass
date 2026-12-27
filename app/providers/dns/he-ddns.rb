# frozen_string_literal: true

class Certificates::DNSHeDdns < Certificates::NativeDNS
  LABEL = 'Hurricane Electric DDNS'
  FIELDS = %w[zone password exclusive].freeze
  HOST = 'dyn.dns.he.net'

  private

  def change(name, value, id)
    return :retained if id
    r = api(:post, '/nic/update', nil, {}, form: {hostname: name, password: c(:password), txt: value}, raw: true)
    check(%w[good nochg].include?(r.split.first))
  end
end

Certificates.register('he-ddns', Certificates::DNSHeDdns)
