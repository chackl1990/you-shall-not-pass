# frozen_string_literal: true

class Certificates::DNSFreedns < Certificates::NativeDNS
  LABEL = 'FreeDNS (afraid.org)'
  FIELDS = %w[zone username password domain_id exclusive].freeze
  HOST = 'freedns.afraid.org'

  private

  def change(name, value, id)
    session(:post,'/zc.php?step=2',{action: 'auth',submit: 'Login',username: c(:username),password: c(:password)},redirect: true)
    domain = record_id(c(:domain_id))
    if id
      check(find_record(domain,name,value) == id)
      session(:post,'/subdomain/delete2.php',{'data_id[]'=>id,submit: 'delete selected'},redirect: true)
      check(find_record(domain,name,value).nil?)
    else
      check(find_record(domain,name,value).nil?)
      session(:post,'/subdomain/save.php?step=2',{type: 'TXT',subdomain: relative_name(name),domain_id: domain,address: JSON.generate(value),send: 'Save!'},redirect: true)
      record_id(find_record(domain,name,value))
    end
  end

  def find_record(domain,name,value)
    doc = html(session(:post,"/subdomain/?limit=#{domain}"))
    check(doc.at_css('table'))
    rows = doc.css('tr').select do |row|
      cells = row.xpath('./td')
      cells[1]&.at_css('a')&.text&.strip == name && cells[2]&.text&.strip == 'TXT'
    end
    return if rows.empty?
    check(rows.one?)
    id = record_id(rows.first.at_css('td input')&.[]('value'))
    address = html(session(:get,"/subdomain/edit.php?data_id=#{id}")).at_css('input[name=address]')&.[]('value')
    check([value,JSON.generate(value)].include?(address))
    id
  end
end

Certificates.register('freedns', Certificates::DNSFreedns)
