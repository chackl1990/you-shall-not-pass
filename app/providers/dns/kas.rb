# frozen_string_literal: true

class Certificates::DNSKas < Certificates::NativeDNS
  LABEL = 'ALL-INKL KAS'
  FIELDS = %w[zone username password].freeze
  HOST = 'kasapi.kasserver.com'

  private

  def change(name, value, id)
    params = {zone_host: zone+'.'}
    rel = relative_name(name)
    unless id
      kas('add_dns_settings',params.merge(record_name: rel,record_type: 'TXT',record_aux: '0',record_data: value))
      return true
    end
    rows = kas('get_dns_settings',params).xpath('.//item[key="ReturnInfo"]/value/item')
    row = unique(rows) do |item|
      %w[record_name record_type record_data].map { |k| item.at_xpath("item[key='#{k}']/value")&.text } == [rel,'TXT',value]
    end
    kas('delete_dns_settings',record_id: record_id(row.at_xpath('item[key="record_id"]/value')&.text))
  end

  def kas(method,params)
    data = JSON.generate(KasUser: c(:username),KasAuthType: 'plain',KasAuthData: c(:password),KasRequestType: method,KasRequestParams: params)
    body = <<~XML
      <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
      <n:KasApi xmlns:n="urn:xmethodsKasApi"><Params>#{escape(data)}</Params></n:KasApi>
      </s:Body></s:Envelope>
    XML
    headers = {'SOAPAction'=>'"urn:xmethodsKasApi#KasApi"'}
    doc = xml(api(:post,'/soap/KasApi.php',nil,headers,wire: body,media: 'text/xml',raw: true))
    check(doc.at_xpath('.//item[key="ReturnString"]/value')&.text == 'TRUE')
    delay = doc.at_xpath('.//item[key="KasFloodDelay"]/value')&.text.to_f
    sleep delay.clamp(0,10) if method == 'get_dns_settings' && delay.positive?
    doc
  end
end

Certificates.register('kas', Certificates::DNSKas)
