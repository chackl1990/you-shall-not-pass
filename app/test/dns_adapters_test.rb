# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/certificates'

# Substitute a transport below DNSProvider#request so method, path, headers and
# the actual serialized payload are exercised without credentials or network.
class DNSAdaptersTest < GateTest
  NAME = '_acme-challenge.www.example.test'
  RELATIVE = '_acme-challenge.www'
  VALUE = 'key-proof_123'
  HEADERS = { 'api_key' => 'api-key', 'api_token' => 'token', 'secret_key' => 'secret',
              'username' => 'alice', 'account' => 'CL123', 'email' => 'al@example.test', 'api_secret' => 'secret',
              'zone' => 'example.test', 'zone_id' => '99', 'domain_id' => '90', 'service_id' => '42', 'server_id' => 'localhost',
              'application_key' => 'app', 'application_secret' => 'secret', 'consumer_key' => 'consumer' }.freeze

  class MockConnection
    attr_accessor :use_ssl, :open_timeout, :read_timeout, :write_timeout

    def initialize(requests, replies)
      @requests = requests
      @replies = replies
    end

    def request(request)
      raise 'Unexpected HTTP request' if @replies.empty?
      raise 'HTTPS required' unless use_ssl
      @requests << request
      answer = @replies.shift
      code = answer == :failure ? '403' : '200'
      response = Net::HTTPResponse::CODE_TO_OBJ.fetch(code).new('1.1', code, 'test')
      response.instance_variable_set(:@read, true)
      response.body = answer.nil? ? '' : JSON.generate(answer)
      response
    end
  end

  def exchange(klass, replies, credentials = HEADERS)
    requests = []
    connection = MockConnection.new(requests, replies)
    factory = lambda do |host, port, proxy|
      assert_equal klass::HOST, host
      assert_equal 443, port
      assert_nil proxy
      connection
    end
    Net::HTTP.stub(:new, factory) do
      adapter = klass.new(credentials)
      assert_raises(ArgumentError) { adapter.create_txt('_acme-challenge.outside.test', VALUE) }
      assert_empty requests
      yield adapter
    end
    assert_empty replies
    requests
  end

  def round_trip(klass, replies)
    requests = exchange(klass, replies) do |adapter|
      record = adapter.create_txt(NAME, VALUE)
      adapter.delete_txt(record)
    end
    requests
  end

  def test_cloudns_form_authentication_and_exact_cleanup
    credentials = HEADERS.merge('auth_type'=>'sub-auth-id', 'auth_id'=>'42', 'auth_password'=>'secret&value')
    success = {'status'=>'Success'}
    rows = {'17'=>{'host'=>RELATIVE, 'type'=>'TXT', 'record'=>'other'},
            '83'=>{'host'=>RELATIVE, 'type'=>'TXT', 'record'=>VALUE},
            '91'=>{'host'=>'other', 'type'=>'TXT', 'record'=>VALUE}}
    create, list, remove = exchange(Certificates::ClouDNS, [success, rows, success], credentials) do |provider|
      provider.delete_txt(provider.create_txt(NAME, VALUE))
    end
    assert_equal %w[/dns/add-record.json /dns/records.json /dns/delete-record.json], [create.path,list.path,remove.path]
    [create,list,remove].each do |request|
      assert_equal 'POST', request.method
      assert_equal 'application/x-www-form-urlencoded', request['Content-Type']
      fields = URI.decode_www_form(request.body).to_h
      assert_equal 'secret&value', fields['auth-password']
      assert_equal '42', fields['sub-auth-id']
      assert_equal 'example.test', fields['domain-name']
      refute_includes request.path, 'secret'
    end
    assert_equal VALUE, URI.decode_www_form(create.body).to_h['record']
    assert_equal '83', URI.decode_www_form(remove.body).to_h['record-id']
    exchange(Certificates::ClouDNS, [success, rows.merge('84'=>rows['83'])], credentials) do |provider|
      assert_raises(Certificates::OrderError) { provider.delete_txt(provider.create_txt(NAME, VALUE)) }
    end
    exchange(Certificates::ClouDNS, [{'status'=>'Failed'}], credentials) do |provider|
      assert_raises(Certificates::OrderError) { provider.create_txt(NAME, VALUE) }
    end
  end

  def test_mijnhost_removes_only_the_exact_record_tuple
    record = {'type'=>'TXT', 'name'=>NAME+'.', 'value'=>VALUE, 'ttl'=>300}
    create, remove = round_trip(Certificates::MijnHost, [{'status'=>200, 'data'=>{'record'=>record}}, {'status'=>200}])
    assert_equal '/api/v2/hosting/42/domains/example.test/dns', create.path
    assert_equal create.path, remove.path
    assert_equal 'api-key', create['API-key']
    assert_equal ['POST','DELETE'], [create.method,remove.method]
    assert_equal record.merge('name'=>RELATIVE), JSON.parse(create.body)['record']
    assert_equal record.reject { |key,_| key=='ttl' }, JSON.parse(remove.body)['record']
    assert_raises(ArgumentError) { Certificates::MijnHost.new(HEADERS).delete_txt(['outside.test',VALUE]) }
  end

  def test_arvancloud_creates_distinct_record_and_deletes_by_id
    create, remove = round_trip(Certificates::Arvan, [{'data'=>{'id'=>'record-42'}}, nil])
    assert_equal '/cdn/4.0/domains/example.test/dns-records', create.path
    assert_equal create.path+'/record-42', remove.path
    assert_equal ['POST','DELETE'], [create.method,remove.method]
    assert_equal 'Apikey api-key', create['Authorization']
    assert_equal({'type'=>'txt','name'=>RELATIVE,'value'=>{'text'=>VALUE},'ttl'=>300},JSON.parse(create.body))
    assert_raises(Certificates::OrderError) { Certificates::Arvan.new(HEADERS).delete_txt('../other') }
  end

  def test_record_id_adapters
    records = [
      ['bunny', 'PUT', '/dnszone/99/records', {'Id'=>34}, ['AccessKey','api-key'],
       {'Type'=>3, 'Name'=>RELATIVE, 'Value'=>VALUE, 'Ttl'=>300}],
      ['dynu', 'POST', '/v2/dns/90/record', {'id'=>34}, ['API-Key','api-key'],
       {'domainId'=>90, 'nodeName'=>RELATIVE, 'textData'=>VALUE, 'recordType'=>'TXT', 'state'=>true}],
      ['godaddy', 'POST', '/v3/domains/zones/example.test/dns-records', {'recordId'=>34}, ['Authorization','Bearer token'],
       {'name'=>RELATIVE, 'type'=>'TXT', 'data'=>VALUE, 'ttl'=>600}],
      ['infomaniak', 'POST','/2/zones/example.test/records', {'data'=>{'id'=>34}}, ['Authorization','Bearer token'],
       {'source'=>RELATIVE, 'type'=>'TXT', 'target'=>VALUE, 'ttl'=>300}],
      ['luadns', 'POST','/v1/zones/99/records', {'id'=>34}, ['Authorization',basic('al@example.test:api-key')],
       {'name'=>NAME+'.', 'type'=>'TXT', 'content'=>VALUE, 'ttl'=>300}],
      ['domeneshop', 'POST','/v0/domains/90/dns', {'id'=>34}, ['Authorization',basic('token:secret')],
       {'host'=>RELATIVE, 'type'=>'TXT', 'data'=>VALUE, 'ttl'=>60}],
      ['namecom', 'POST','/core/v1/domains/example.test/records', {'id'=>34}, ['Authorization',basic('alice:token')],
       {'host'=>RELATIVE, 'type'=>'TXT', 'answer'=>VALUE, 'ttl'=>300}]
    ]
    records.each do |slug, verb, path, record, auth, payload|
      klass = Certificates.send(:registry).fetch(slug)
      create, delete = round_trip(klass, [record, nil])
      assert_equal [verb, path], [create.method, create.path]
      assert_equal payload, JSON.parse(create.body)
      assert_equal auth.last, create[auth.first]
      assert_equal auth.last, delete[auth.first]
      assert_equal ['DELETE', path+'/34'], [delete.method, delete.path]
      assert_nil delete.body
      assert_raises(Certificates::OrderError) { klass.new(HEADERS).delete_txt('../other') }
    end
  end

  def test_ionos_checks_conflicts_before_creation_and_deletes_by_id
    current = {'name'=>'example.test', 'records'=>[{'type'=>'TXT', 'content'=>'previous'}]}
    created = [{'id'=>'record-42', 'name'=>NAME, 'type'=>'TXT'}]
    check, create, delete = round_trip(Certificates::IONOS, [current, created, nil])
    assert_equal "/dns/v1/zones/99?recordName=#{NAME}", check.path
    assert_equal 'api-key', check['X-API-Key']
    assert_equal 'POST', create.method
    assert_equal [VALUE], JSON.parse(create.body).map { |r| r['content'] }
    assert_equal '/dns/v1/zones/99/records/record-42', delete.path
    exchange(Certificates::IONOS, [current.merge('records'=>[{'type'=>'CNAME'}])]) do |provider|
      assert_raises(Certificates::OrderError) { provider.create_txt(NAME, VALUE) }
    end
  end

  def test_ovh_signed_record_creation_and_publication
    requests = round_trip(Certificates::OVH, [{'id'=>12}, nil, nil, nil])
    assert_equal %w[POST POST DELETE POST], requests.map(&:method)
    assert_equal %w[record refresh record/12 refresh], requests.map { |r| r.path.delete_prefix('/1.0/domain/zone/example.test/') }
    assert_equal RELATIVE, JSON.parse(requests.first.body)['subDomain']
    requests.each do |req|
      assert_equal 'app', req['X-Ovh-Application']
      parts = ['secret', 'consumer', req.method, "https://api.eu.ovhcloud.com#{req.path}", req.body.to_s, req['X-Ovh-Timestamp']]
      assert_equal '$1$'+OpenSSL::Digest::SHA1.hexdigest(parts.join('+')), req['X-Ovh-Signature']
    end
  end

  def test_ovh_cleanup_when_refresh_fails
    requests = exchange(Certificates::OVH, [{'id'=>12}, :failure, nil, nil]) do |provider|
      assert_raises(Certificates::OrderError) { provider.create_txt(NAME, VALUE) }
    end
    assert_equal 'DELETE', requests[2].method
    assert_match %r{/record/12\z}, requests[2].path
  end

  def test_simply_keeps_trailing_slash
    create, remove = round_trip(Certificates::Simply, [{'record'=>{'id'=>64}}, nil])
    assert_equal 'Bearer token', create['Authorization']
    assert_equal 'POST', create.method
    assert_equal RELATIVE, JSON.parse(create.body)['name']
    assert_equal VALUE, JSON.parse(create.body)['data']
    assert_equal '/3/products/example.test/dns/records/', create.path
    assert_equal create.path+'64/', remove.path
    assert_equal 'DELETE', remove.method
  end

  def test_spaceship_matches_the_exact_txt_value_and_preserves_conflict_checks
    create, remove = round_trip(Certificates::Spaceship, [nil,nil])
    assert_equal ['PUT','DELETE'], [create.method,remove.method]
    assert_equal '/api/v1/dns/records/example.test', create.path
    assert_equal 'api-key', create['X-API-Key']
    assert_equal 'secret', create['X-API-Secret']
    record = {'name'=>RELATIVE,'value'=>VALUE,'type'=>'TXT'}
    assert_equal({'items'=>[record.merge('ttl'=>600)], 'force'=>false},JSON.parse(create.body))
    assert_equal [record], JSON.parse(remove.body)
  end

  def test_glesys_body_identifier_and_result_code
    status = {'code'=>200}
    create, remove = round_trip(Certificates::GleSYS,
      [{'response'=>{'status'=>status,'record'=>{'recordid'=>72}}}, {'response'=>{'status'=>status}}])
    assert_equal basic('CL123:api-key'), create['Authorization']
    assert_equal '/domain/addrecord', create.path
    assert_equal '/domain/deleterecord', remove.path
    assert_equal RELATIVE, JSON.parse(create.body)['host']
    assert_equal({'recordid'=>72}, JSON.parse(remove.body))
    exchange(Certificates::GleSYS, [{'response'=>{'status'=>{'code'=>400}}}]) do |provider|
      assert_raises(Certificates::OrderError) { provider.create_txt(NAME, VALUE) }
    end
  end

  def test_dns_made_easy_signatures_and_rejection_of_collection_delete
    create, remove = round_trip(Certificates::DNSMadeEasy, [{'id'=>41},nil])
    assert_equal '/V2.0/dns/managed/90/records/', create.path
    assert_equal '/V2.0/dns/managed/90/records/41', remove.path
    assert_equal 'DELETE', remove.method
    [create, remove].each do |request|
      expected = OpenSSL::HMAC.hexdigest('SHA1','secret',request['x-dnsme-requestDate'])
      assert_equal expected, request['x-dnsme-hmac']
    end
    exchange(Certificates::DNSMadeEasy, []) do |provider|
      ['', '0', '../', nil].each do |bad_id|
        assert_raises(Certificates::OrderError) { provider.delete_txt(bad_id) }
      end
    end
  end

  def test_websupport_cleanup_requires_an_exact_match
    record = {'name'=>RELATIVE, 'content'=>VALUE, 'type'=>'TXT', 'id'=>18}
    other = record.merge('id'=>33, 'name'=>'other')
    results = {'totalRecords'=>2, 'data'=>[other,record]}
    create, lookup, remove = round_trip(Certificates::Websupport, [nil,results,nil])
    assert_equal '/v2/service/42/dns/record', create.path
    assert_equal record.except('id'), JSON.parse(create.body).except('ttl')
    assert_equal 'GET', lookup.method
    assert_equal 'filters%5Bcontent%5D='+VALUE, lookup.path.split('?').last
    assert_equal 'DELETE', remove.method
    assert_equal create.path+'/18', remove.path
    exchange(Certificates::Websupport, [nil,results.merge('totalRecords'=>3)]) do |provider|
      token = provider.create_txt(NAME, VALUE)
      assert_raises(Certificates::OrderError) { provider.delete_txt(token) }
    end
  end

  def test_gandi_only_changes_the_single_proof
    add, remove = round_trip(Certificates::Gandi, [{}, nil])
    assert_equal '/v5/livedns/domains/example.test/records/_acme-challenge.www/TXT', add.path
    assert_equal add.path, remove.path
    assert_equal 'PATCH', remove.method
    assert_equal({'add_rrset_values'=>[JSON.generate(VALUE)]}, JSON.parse(add.body))
    assert_equal({'remove_rrset_values'=>[JSON.generate(VALUE)]}, JSON.parse(remove.body))
  end

  def test_scaleway_cleanup_selects_by_name_type_and_value
    add, remove = round_trip(Certificates::Scaleway, [{}, {}])
    assert_equal '/domain/v2beta1/dns-zones/example.test/records', add.path
    assert_equal 'secret', add['X-Auth-Token']
    assert_equal 'PATCH', remove.method
    data = {'name'=>RELATIVE, 'type'=>'TXT', 'data'=>JSON.generate(VALUE)}
    assert_equal data.merge('ttl'=>300), JSON.parse(add.body).dig('changes',0,'add','records',0)
    assert_equal data, JSON.parse(remove.body).dig('changes',0,'delete','id_fields')
  end

  def test_powerdns_restricts_endpoint_and_never_uses_replace
    bad = Class.new(Certificates::PowerDNS)
    bad.const_set(:HOST, 'http://example.test/invalid')
    assert_raises(ArgumentError) { bad.new(HEADERS) }
    adapter = Class.new(Certificates::PowerDNS)
    adapter.const_set(:HOST,'dns.example.test')
    calls = round_trip(adapter, [nil,nil])
    calls.zip(%w[EXTEND PRUNE]).each do |request, operation|
      assert_equal '/api/v1/servers/localhost/zones/example.test.', request.path
      assert_equal 'PATCH', request.method
      rrset = JSON.parse(request.body).fetch('rrsets').first
      assert_equal NAME+'.', rrset.fetch('name')
      assert_equal operation, rrset.fetch('changetype')
      assert_equal [{'content'=>JSON.generate(VALUE), 'disabled'=>false}], rrset.fetch('records')
    end
  end

  private

  def basic(value) = 'Basic '+Base64.strict_encode64(value)
end
