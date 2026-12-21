# frozen_string_literal: true

class Certificates::HetznerCloud < Certificates::DNSProvider
  LABEL = 'Hetzner Cloud'
  FIELDS = %w[api_token zone].freeze
  HOST = 'api.hetzner.cloud'

  def create_txt(name, value)
    record = [relative_name(name), JSON.generate(value)]
    change('add_records', *record)
    record
  end

  def delete_txt(record)
    change('remove_records', *record)
  end

  private

  def change(operation, name, value)
    path = "/v1/zones/#{zone}/rrsets/#{name}/TXT/actions/#{operation}"
    body = { records: [{ value: value }] }
    body[:ttl] = 60 if operation == 'add_records'
    action = request(Net::HTTP::Post, path, headers: bearer, body: body).fetch('action')
    id = record_id(action.fetch('id'))
    30.times do
      return if action.fetch('status') == 'success'
      raise Certificates::OrderError, 'Hetzner Cloud DNS request failed' if action.fetch('status') == 'error'
      sleep 1
      action = request(Net::HTTP::Get, "/v1/actions/#{id}", headers: bearer).fetch('action')
    end
    raise Certificates::OrderError, 'Hetzner Cloud DNS request timed out'
  end
end

Certificates.register('hetzner-cloud', Certificates::HetznerCloud)
