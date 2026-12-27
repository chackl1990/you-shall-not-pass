# frozen_string_literal: true

class Certificates::DNSBeget < Certificates::NativeDNS
  LABEL = 'Beget'
  FIELDS = %w[zone username password exclusive].freeze
  HOST = 'api.beget.com'

  private

  def change(name, value, id)
    data = call('getData',fqdn: name)
    check(data['set_type'].to_i == 1)
    records = data.fetch('records')
    check(records.is_a?(Hash) && records.all? { |type,rows| type == 'TXT' || rows.empty? })
    rows = records.fetch('TXT',[])
    check(id ? rows.one? && rows.first['txtdata'] == value : rows.empty?)
    check(call('changeRecords',fqdn: name,records: {TXT: id ? [] : [{priority: 10,value: value}]}))
  end

  def call(action,params)
    form = {login: c(:username),passwd: c(:password),input_format: 'json',output_format: 'json',input_data: JSON.generate(params)}
    result = api(:post,"/api/dns/#{action}",nil,{},form: form)
    check(result['status'] == 'success' && result.dig('answer','status') == 'success')
    result.fetch('answer').fetch('result')
  end
end

Certificates.register('beget', Certificates::DNSBeget)
