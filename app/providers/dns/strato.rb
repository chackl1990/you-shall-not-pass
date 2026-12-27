# frozen_string_literal: true

class Certificates::DNSStrato < Certificates::NativeDNS
  LABEL = 'STRATO'
  FIELDS = %w[zone username password package_id exclusive].freeze
  HOST = 'www.strato.de'

  private

  def change(name, value, id)
    path = '/apps/CustomerService'
    session(:get,path)
    session(:post,path,{identifier: c(:username),passwd: c(:password),'action_customer_login.x'=>'Login'},redirect: true)
    sid = URI.decode_www_form(URI.parse(@location.to_s).query.to_s).to_h.fetch('sessionID')
    params = {sessionID: sid,cID: record_id(c(:package_id)),node: 'ManageDomains',vhost: zone}
    url = query(path,params.merge(action_show_txt_records: ''))
    rows,button = records(url)
    entry = [relative_name(name),'TXT',value]
    check(id ? rows == [entry] : rows.empty?)
    prefix,type,data = id ? ['','TXT',''] : entry
    session(:post,path,params.merge(prefix: prefix,type: type,value: data,action_change_txt_records: button),redirect: true)
    check(records(url).first == (id ? [] : [entry]))
  end

  def records(url)
    doc = html(session(:get,url))
    form = doc.at_css('input[name=action_change_txt_records]')&.ancestors('form')&.first
    check(form)
    types = form.css('select[name=type] option[selected]').map { |el| el['value'] }
    prefixes = form.css('input[name=prefix]').map { |el| el['value'] }
    values = form.css('textarea[name=value]').map(&:text)
    check(types.size == prefixes.size && types.size == values.size && types.size == form.css('select[name=type]').size)
    [prefixes.zip(types,values).reject { |p,_,v| p == '' && v == '' },form.at_css('input[name=action_change_txt_records]')['value']]
  end
end

Certificates.register('strato', Certificates::DNSStrato)
