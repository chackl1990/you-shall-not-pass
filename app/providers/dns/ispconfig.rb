# frozen_string_literal: true

class Certificates::DNSIspconfig < Certificates::PanelDNS
  LABEL = 'ISPConfig'
  FIELDS = %w[zone username password server_id client_id zone_id].freeze
  SLUG = 'ispconfig'

  private

  def change(name, value, id)
    session = call_panel('login', username: c(:username), password: c(:password), client_login: false)
    begin
      if id
        check(call_panel('dns_txt_delete', session_id: session, primary_id: id, update_serial: true).to_s == '1')
      else
        data = {zone: c(:zone_id), server_id: c(:server_id), name: name+'.', type: 'txt', data: value,
                ttl: '300', aux: '0', active: 'y', stamp: Time.now.utc.strftime('%F %T'), update_serial: true}
        record_id(call_panel('dns_txt_add', session_id: session, client_id: c(:client_id), params: data, update_serial: true))
      end
    ensure
      begin
        call_panel('logout', session_id: session)
      rescue StandardError
        warn 'ISPConfig session logout failed'
      end
    end
  end

  def call_panel(method, body)
    r = api(:post, "/remote/json.php?#{method}", body, {})
    check(r['code']=='ok')
    r.fetch('response')
  end
end

Certificates.register('ispconfig', Certificates::DNSIspconfig)
