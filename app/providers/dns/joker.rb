# frozen_string_literal: true

class Certificates::DNSJoker < Certificates::NativeDNS
  LABEL = 'Joker.com Dynamic DNS'
  FIELDS = %w[zone username password exclusive].freeze
  HOST = 'svc.joker.com'

  private

  def change(name, value, id)
    form = {username: c(:username), password: c(:password), zone: zone, label: relative_name(name),
            type: 'TXT', value: id ? '' : value}
    check(api(:post, '/nic/replace', nil, {}, form: form, raw: true).start_with?('OK'))
  end
end

Certificates.register('joker', Certificates::DNSJoker)
