# frozen_string_literal: true

class Certificates::DNSMchost24 < Certificates::NativeDNS
  LABEL = 'MC-Host24'
  FIELDS = %w[zone api_token domain_id].freeze
  HOST = 'mc-host24.de'

  private

  def change(name, value, id)
    path = "/api/v1/domain/#{record_id(c(:domain_id))}"
    auth = {'Authorization'=>c(:api_token)}
    row = {'sld'=>relative_name(name), 'type'=>'TXT', 'target'=>value}
    if id
      result = api(:get,path+'/info',nil,auth)
      check(result['status']=='SUCCESS')
      matches = result.dig('data','records').select { |item| item.slice(*row.keys)==row }
      check(matches.one?)
      result = api(:delete, path+'/dns/'+record_id(matches.first['id']),nil,auth)
    else
      result = api(:post,path+'/dns',row,auth)
    end
    check(result['status']=='SUCCESS')
  end
end

Certificates.register('mchost24', Certificates::DNSMchost24)
