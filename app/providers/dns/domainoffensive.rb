# frozen_string_literal: true

class Certificates::DNSDomainoffensive < Certificates::NativeDNS
  LABEL = 'Domain-Offensive'
  FIELDS = %w[zone api_token exclusive].freeze
  HOST = 'my.do.de'

  private

  def change(name, value, id)
    data = {domain: name, token: c(:api_token)}.merge(id ? {action: 'delete'} : {value: value})
    check(api(:get, query('/api/letsencrypt', data), nil, {})['success'] == true)
  end
end

Certificates.register('domainoffensive', Certificates::DNSDomainoffensive)
