# frozen_string_literal: true

class Certificates::ClouDNS < Certificates::DNSProvider
  LABEL = 'ClouDNS'
  FIELDS = %w[auth_type auth_id auth_password zone].freeze
  HOST = 'api.cloudns.net'

  def create_txt(name, value)
    host = relative_name(name)
    verify_status(call('add-record', 'record-type'=>'TXT', 'host'=>host, 'record'=>value, 'ttl'=>60))
    [name, value]
  end

  def delete_txt(receipt)
    unless receipt.is_a?(Array) && receipt.size == 2 && receipt.all? { |v| v.is_a?(String) }
      raise Certificates::OrderError, 'Invalid DNS receipt'
    end
    name, value = receipt
    host = relative_name(name)
    matches = []
    # The create endpoint does not guarantee a record ID. Use the filtered
    # record list, refuse ambiguity and never delete a whole TXT RRset.
    20.times do |index|
      rows = call('records', 'host'=>host, 'type'=>'TXT', 'rows-per-page'=>100, 'page'=>index+1, 'include-notes'=>0)
      rows = {} if rows == []
      unless rows.is_a?(Hash) && rows.values.all? { |row| row.is_a?(Hash) }
        raise Certificates::OrderError, 'Unexpected ClouDNS record list'
      end
      rows.each do |id, row|
        matches << record_id(id) if row['type']=='TXT' && row['host']==host && row['record']==value
      end
      if rows.size < 100
        return if matches.empty?
        raise Certificates::OrderError, 'Ambiguous ClouDNS TXT record' unless matches.size == 1
        return verify_status(call('delete-record', 'record-id'=>matches.first))
      end
    end
    raise Certificates::OrderError, 'ClouDNS record list exceeded cleanup limit'
  end

  private

  def call(operation, params)
    auth_type = @credentials.fetch('auth_type')
    unless %w[auth-id sub-auth-id sub-auth-user].include?(auth_type)
      raise ArgumentError, 'ClouDNS auth_type must be auth-id, sub-auth-id or sub-auth-user'
    end
    request(Net::HTTP::Post, "/dns/#{operation}.json", form: params.merge(auth_type=>@credentials.fetch('auth_id'), 'auth-password'=>@credentials.fetch('auth_password'), 'domain-name'=>zone))
  end

  def verify_status(result)
    raise Certificates::OrderError, 'ClouDNS rejected the DNS change' unless result.is_a?(Hash) && result['status']=='Success'
  end
end

Certificates.register('cloudns', Certificates::ClouDNS)
