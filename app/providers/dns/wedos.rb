# frozen_string_literal: true

class Certificates::DNSWedos < Certificates::NativeDNS
  LABEL = 'WEDOS'
  FIELDS = %w[zone username password].freeze
  HOST = 'api.wedos.com'

  private

  def change(name, value, id)
    row = {name: relative_name(name), type: 'TXT', rdata: value, ttl: 300}
    if id
      records = wapi('dns-rows-list').fetch('row')
      matches = records.select { |r| r['name']==row[:name] && r['rdtype']=='TXT' && r['rdata']==value }
      check(matches.one?)
      wapi('dns-row-delete',row_id: record_id(matches.first['ID']))
    else
      wapi('dns-row-add',row)
    end
    wapi('dns-domain-commit')
  end

  def wapi(command, data={})
    now = Time.now.utc
    # WAPI authentication uses the current civil hour in Prague.
    transitions = [3,10].map do |month|
      last = Time.utc(now.year,month,31,1)
      last - last.wday * 86_400
    end
    hour = (now + (now >= transitions.first && now < transitions.last ? 7200 : 3600)).strftime('%H')
    digest = OpenSSL::Digest::SHA1
    auth = digest.hexdigest(c(:username)+digest.hexdigest(c(:password))+hour)
    body = {user: c(:username), auth: auth, command: command, data: data.merge(domain: zone)}
    r = api(:post,'/wapi/json',nil,{},form: {request: JSON.generate(request: body)}).fetch('response')
    check(r['code'].to_s=='1000' && r['command']==command)
    r['data']
  end
end

Certificates.register('wedos', Certificates::DNSWedos)
