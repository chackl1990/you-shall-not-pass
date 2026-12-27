# frozen_string_literal: true

class Certificates::DNSCorenetworks < Certificates::NativeDNS
  LABEL = 'Core Networks'
  FIELDS = %w[zone username password].freeze
  HOST = 'beta.api.core-networks.de'

  private

  def change(name, value, id)
    auth = api(:post, '/auth/token', {login: c(:username), password: c(:password)}, {})
    headers = {'Authorization'=>"Bearer #{auth.fetch('token')}"}
    path = "/dnszones/#{zone}/records/"
    data = {name: relative_name(name), type: 'TXT', ttl: 3600, data: value}
    api(:post, id ? path+'delete' : path, data, headers)
    begin
      api(:post, path+'commit', nil, headers)
    rescue StandardError
      api(:post, path+'delete', data, headers) unless id
      raise
    end
  end
end

Certificates.register('corenetworks', Certificates::DNSCorenetworks)
