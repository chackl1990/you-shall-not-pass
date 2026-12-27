# frozen_string_literal: true

class Certificates::DNSCpanel < Certificates::PanelDNS
  LABEL = 'cPanel UAPI'
  FIELDS = %w[zone username api_token].freeze
  SLUG = 'cpanel'

  private

  def change(name, value, id)
    rows = uapi('parse_zone', zone: zone)
    encode = ->(text) { [text].pack('m0') }
    soa = rows.find { |r| r['record_type']=='SOA' && r['dname_b64']==encode.call(zone+'.') }
    check(soa)
    serial = Integer(soa.fetch('data_b64').fetch(2).unpack1('m0'))
    items = rows.select { |r| r['record_type']=='TXT' && r['dname_b64']==encode.call(name+'.') }
    if id
      found = items.select { |r| r['data_b64']==[encode.call(value)] }
      check(found.one?)
      change = {remove: Integer(found.first.fetch('line_index'))}
    else
      change = {add: JSON.generate(dname: name+'.', ttl: 300, record_type: 'TXT', data: [value])}
    end
    uapi('mass_edit_zone', change.merge(zone: zone, serial: serial))
  end

  def uapi(action, data)
    r = api(:get, query("/execute/DNS/#{action}",data), nil, {'Authorization'=>"cpanel #{c(:username)}:#{c(:api_token)}"})
    check(r['status']==1)
    r.fetch('data')
  end
end

Certificates.register('cpanel', Certificates::DNSCpanel)
