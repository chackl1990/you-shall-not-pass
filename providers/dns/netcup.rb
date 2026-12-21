# frozen_string_literal: true

class Certificates::Netcup < Certificates::DNSProvider
  LABEL = 'netcup'
  FIELDS = %w[customer_number api_key api_password zone].freeze
  HOST = 'ccp.netcup.net'

  def create_txt(name, value)
    record = { 'hostname' => relative_name(name), 'type' => 'TXT', 'destination' => value }
    session do |params|
      update(params, record)
    end
    record
  end

  def delete_txt(record)
    session do |params|
      response = call('infoDnsRecords', params)
      matching = response.fetch('dnsrecords').select { |item| item.slice(*record.keys) == record }
      raise Certificates::OrderError, 'netcup cleanup requires one matching TXT record' unless matching.size == 1
      update(params, record.merge('id' => record_id(matching.first.fetch('id')), 'deleterecord' => true))
    end
  end

  private

  def update(params, record)
    call('updateDnsRecords', params.merge(dnsrecordset: { dnsrecords: [record] }))
  end

  def session
    auth = { customernumber: @credentials.fetch('customer_number'), apikey: @credentials.fetch('api_key') }
    id = call('login', auth.merge(apipassword: @credentials.fetch('api_password'))).fetch('apisessionid')
    yield auth.merge(apisessionid: id, domainname: zone)
  ensure
    call('logout', auth.merge(apisessionid: id)) if id
  end

  def call(action, params)
    result = request(Net::HTTP::Post, '/run/webservice/servers/endpoint.php?JSON', body: { action: action, param: params })
    raise Certificates::OrderError, 'netcup DNS operation failed' unless result.fetch('status') == 'success'
    result['responsedata']
  end
end

Certificates.register('netcup', Certificates::Netcup)
