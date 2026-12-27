# frozen_string_literal: true

class Certificates::DNSHostinger < Certificates::NativeDNS
  LABEL = 'Hostinger DNS'
  FIELDS = %w[zone api_token exclusive].freeze
  HOST = 'developers.hostinger.com'

  private

  def change(name, value, id)
    path = "/api/dns/v1/zones/#{zone}"
    filter = {'name'=>relative_name(name),'type'=>'TXT'}
    rows = api(:get,path).select { |row| row.slice(*filter.keys)==filter }
    if id
      check(rows.one? && [[value],[JSON.generate(value)]].include?(rows.first.fetch('records').map { |r| r['content'] }))
      api(:delete,path,{filters: [filter]})
    else
      check(rows.empty?)
      api(:put,path,{overwrite: false, zone: [filter.merge(ttl: 300, records: [{content: value}])]})
    end
  end
end

Certificates.register('hostinger', Certificates::DNSHostinger)
