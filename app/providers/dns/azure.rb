# frozen_string_literal: true

class Certificates::DNSAzure < Certificates::NativeDNS
  LABEL = 'Microsoft Azure DNS'
  FIELDS = %w[zone tenant_id client_id client_secret subscription resource_group exclusive].freeze
  HOST = 'management.azure.com'

  private

  def change(name, value, id)
    form = {client_id: c(:client_id), client_secret: c(:client_secret), grant_type: 'client_credentials',
            scope: 'https://management.azure.com/.default'}
    token = api(:post, "/#{record_id(c(:tenant_id))}/oauth2/v2.0/token", nil, {}, form: form,
                endpoint: 'login.microsoftonline.com').fetch('access_token')
    path = "/subscriptions/#{record_id(c(:subscription))}/resourceGroups/#{record_id(c(:resource_group))}/providers/Microsoft.Network/dnsZones/#{zone}/TXT/#{relative_name(name)}?api-version=2018-05-01"
    headers = {'Authorization'=>"Bearer #{token}"}
    return api(:delete, path, nil, headers.merge('If-Match'=>id)) if id
    body = {properties: {TTL: 60, TXTRecords: [{value: [value]}]}}
    tag = api(:put, path, body, headers.merge('If-None-Match'=>'*')).fetch('etag')
    check(tag.is_a?(String) && !tag.empty? && tag != '*')
    tag
  end
end

Certificates.register('azure', Certificates::DNSAzure)
