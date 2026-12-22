# frozen_string_literal: true

class Certificates::PowerDNS < Certificates::DNSProvider
  LABEL = 'PowerDNS Authoritative'
  FIELDS = %w[api_key zone server_id].freeze
  # The operator chooses this endpoint at container startup, never via a form.
  HOST = ENV.fetch('NRG_POWERDNS_HOST', '').freeze

  def initialize(credentials)
    super
    hostname = self.class::HOST
    unless Certificates::NAME.match?(hostname) && !hostname.include?('*') && hostname.bytesize <= 253
      raise ArgumentError, 'Configure NRG_POWERDNS_HOST as a lowercase DNS name served over HTTPS on port 443.'
    end
  end

  def create_txt(name, value)
    relative_name(name)
    record = { name: "#{name}.", type: 'TXT', records: [{ content: JSON.generate(value), disabled: false }] }
    change(record.merge(changetype: 'EXTEND', ttl: 300))
    record
  end

  def delete_txt(record)
    change(record.merge(changetype: 'PRUNE'))
  end

  private

  def change(rrset)
    server = record_id(@credentials.fetch('server_id'))
    request(Net::HTTP::Patch, "/api/v1/servers/#{server}/zones/#{zone}.",
            headers: { 'X-API-Key' => @credentials.fetch('api_key') }, body: { rrsets: [rrset] })
  end
end

Certificates.register('powerdns', Certificates::PowerDNS)
