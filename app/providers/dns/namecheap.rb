# frozen_string_literal: true

class Certificates::DNSNamecheap < Certificates::NativeDNS
  LABEL = 'Namecheap'
  FIELDS = %w[zone api_user api_key username client_ip exclusive].freeze
  HOST = 'api.namecheap.com'

  private

  def change(name, value, id)
    rel = relative_name(name)
    before = hosts
    # setHosts replaces the zone. Only round-trip plain challenge TXT records.
    check(before.all? { |r| r[:RecordType] == 'TXT' && r[:HostName].start_with?('_acme-challenge') })
    after = before.dup
    if id
      row = unique(after) { |r| r.values_at(:HostName,:Address) == [rel,value] }
      after.delete(row)
    else
      check(before.none? { |r| r[:HostName] == rel })
      after << {HostName: rel,RecordType: 'TXT',Address: value,TTL: '300'}
    end
    check(hosts == before)
    fields = {}
    after.each_with_index { |row,i| row.each { |k,v| fields["#{k}#{i+1}"] = v } }
    check(command('setHosts',fields).at_xpath('.//DomainDNSSetHostsResult')&.[]('IsSuccess')&.downcase == 'true')
  end

  def hosts
    result = command('getHosts',{}).at_xpath('.//DomainDNSGetHostsResult')
    check(result && result['IsUsingOurDNS'].to_s.downcase == 'true')
    result.element_children.map do |r|
      check(r.name == 'host' && r['Name'] && r['Address'] && r['TTL'])
      {HostName: r['Name'],RecordType: r['Type'],Address: r['Address'],TTL: r['TTL']}
    end
  end

  def command(action,fields)
    sld,tld = zone.split('.',2)
    form = fields.merge(ApiUser: c(:api_user),ApiKey: c(:api_key),UserName: c(:username),ClientIp: c(:client_ip),
                        SLD: sld,TLD: tld,Command: "namecheap.domains.dns.#{action}")
    doc = xml(api(:post,'/xml.response',nil,{},form: form,raw: true))
    check(doc['Status'] == 'OK')
    doc
  end
end

Certificates.register('namecheap', Certificates::DNSNamecheap)
