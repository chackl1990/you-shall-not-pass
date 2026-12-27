# frozen_string_literal: true

class Certificates::DNSIpProjects < Certificates::NativeDNS
  LABEL = 'IP-Projects'
  FIELDS = %w[zone api_key].freeze
  HOST = 'api.ip-projects.de'

  private

  def change(name, value, id)
    data = {domain: name.delete_prefix('_acme-challenge.'), key: name, value: value}
    api(:post, "/v1/dns/acme/#{id ? 'remove' : 'add'}", data, {'X-API-Key'=>c(:api_key)}, raw: true)
  end
end

Certificates.register('ip-projects', Certificates::DNSIpProjects)
