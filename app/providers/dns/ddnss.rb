# frozen_string_literal: true

class Certificates::DNSDdnss < Certificates::NativeDNS
  LABEL = 'DDNSS'
  FIELDS = %w[zone api_token exclusive].freeze
  HOST = 'ddnss.de'

  private

  def change(name, value, id)
    data = {key: c(:api_token), host: name, txtm: id ? 2 : 1}
    data[:txt] = value unless id
    check(api(:get, query('/upd.php', data), nil, {}, raw: true).include?('Updated 1 hostname.'))
  end
end

Certificates.register('ddnss', Certificates::DNSDdnss)
