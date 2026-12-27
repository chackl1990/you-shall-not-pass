# frozen_string_literal: true

class Certificates::DNSAcmedns < Certificates::PanelDNS
  LABEL = 'ACME-DNS'
  FIELDS = %w[zone username password subdomain owner].freeze
  SLUG = 'acmedns'

  private

  def change(name, value, id)
    check(name == c(:owner))
    return :retained if id
    r = api(:post, '/update', {subdomain: record_id(c(:subdomain)), txt: value},
            {'X-Api-User'=>c(:username),'X-Api-Key'=>c(:password)})
    check(r['txt']==value)
  end
end

Certificates.register('acmedns', Certificates::DNSAcmedns)
