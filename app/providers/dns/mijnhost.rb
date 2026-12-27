# frozen_string_literal: true

class Certificates::MijnHost < Certificates::DNSProvider
  LABEL = 'my.host (hosting DNS)'
  FIELDS = %w[api_key zone service_id].freeze
  HOST = 'mijn.host'

  def create_txt(name, value)
    host = relative_name(name)
    result = call(Net::HTTP::Post, {'type'=>'TXT', 'name'=>host, 'value'=>value, 'ttl'=>300})
    row = result.dig('data','record')
    unless row.is_a?(Hash) && row['type']=='TXT' && row['name']==name+'.' && row['value']==value
      raise Certificates::OrderError, 'Unexpected my.host record receipt'
    end
    [name, value]
  end

  def delete_txt(receipt)
    unless receipt.is_a?(Array) && receipt.size == 2 && receipt.all? { |v| v.is_a?(String) }
      raise Certificates::OrderError, 'Invalid DNS receipt'
    end
    name, value = receipt
    relative_name(name)
    call(Net::HTTP::Delete, {'type'=>'TXT', 'name'=>name+'.', 'value'=>value})
  end

  private

  def call(method, record)
    result = request(method, "/api/v2/hosting/#{record_id(@credentials.fetch('service_id'))}/domains/#{zone}/dns",
                     body: {'record'=>record}, headers: {'API-key'=>@credentials.fetch('api_key'), 'User-Agent'=>'DNS-01'})
    raise Certificates::OrderError, 'my.host rejected the DNS change' unless result['status']==200
    result
  end
end

Certificates.register('mijnhost', Certificates::MijnHost)
