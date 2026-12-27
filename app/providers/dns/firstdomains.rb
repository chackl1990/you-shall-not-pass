# frozen_string_literal: true

class Certificates::DNSFirstdomains < Certificates::NativeDNS
  LABEL = '1st Domains'
  FIELDS = %w[zone username password].freeze
  HOST = 'www2.1stdomains.nz'

  private

  def change(name, value, id)
    headers = {'Referer'=>"https://#{HOST}/client/account_manager.php"}
    session(:post,'/client/login.php',{action: 'login',account_login: c(:username),account_password: c(:password)},headers: headers,redirect: true)
    if id
      row = unique(command('load_records').fetch('rows')) { |r| r.dig('cell',3) == value && r['cell'][2] == 'TXT' && [name,relative_name(name)].include?(r['cell'][1]) }
      command('del_records',checked_records: record_id(row['cell'][0]))
    else
      command('add_record',host_name: name,record_type: 'TXT',record_content: value)
    end
  end

  def command(action, fields={})
    form = fields.merge(library: 'zone_manager',domain_name: zone,action: action)
    reply = JSON.parse(session(:post,'/client/json_wrapper.php',form))
    check(reply.is_a?(Hash) && !reply['errors'] && !reply['error'])
    reply
  end
end

Certificates.register('firstdomains', Certificates::DNSFirstdomains)
