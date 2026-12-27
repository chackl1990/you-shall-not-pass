# frozen_string_literal: true

class Certificates::DNSHe < Certificates::NativeDNS
  LABEL = 'Hurricane Electric DNS'
  FIELDS = %w[zone username password zone_id].freeze
  HOST = 'dns.he.net'

  private

  def change(name, value, id)
    session(:get,'/')
    session(:post,'/',{email: c(:username),pass: c(:password)},redirect: true)
    params = {menu: 'edit_zone',hosted_dns_editzone: 1,hosted_dns_zoneid: record_id(c(:zone_id))}
    if id
      row = unique(records(params,name,value)) { |r| r['id'] == id }
      session(:post,'/',params.merge(hosted_dns_delrecord: 1,hosted_dns_delconfirm: 'delete',hosted_dns_recordid: row['id']),redirect: true)
      check(records(params,name,value).empty?)
    else
      check(records(params,name,value).empty?)
      session(:post,'/',params.merge(hosted_dns_editrecord: 'Submit',Name: name,Type: 'TXT',Content: value,Priority: '',TTL: 300),redirect: true)
      record_id(unique(records(params,name,value)) { true }['id'])
    end
  end

  def records(params,name,value)
    table = html(session(:get,query('/',params))).at_css('#dns_main_content table')
    check(table)
    table.css('tr.dns_tr').select do |r|
      cells = r.css('td')
      cells[2]&.text&.strip&.delete_suffix('.') == name && cells[3]&.text&.strip == 'TXT' && cells[6]&.[]('data') == JSON.generate(value)
    end
  end
end

Certificates.register('he', Certificates::DNSHe)
