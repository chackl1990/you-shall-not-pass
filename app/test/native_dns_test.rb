# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/certificates'

class NativeDNSTest < GateTest
  NAME = '_acme-challenge.www.example.test'
  REL = '_acme-challenge.www'
  VALUE = 'abc123-A_456'
  KEY = OpenSSL::PKey::RSA.generate(2048)
  CREDS = {'username'=>'alice','password'=>'secret','zone'=>'example.test','owner'=>NAME,
           'api_token'=>'token','api_key'=>'key','exclusive'=>'yes','service_id'=>'33','domain_id'=>'44',
           'site_id'=>'4','subdomain'=>'abc','private_key_base64'=>[KEY.to_pem].pack('m0')}.freeze

  class Connection
    attr_accessor :use_ssl, :open_timeout, :read_timeout, :write_timeout
    def initialize(requests, replies, host)
      @requests, @replies, @host = requests, replies, host
    end

    def request(req)
      raise 'Unexpected transport' unless use_ssl && !@replies.empty?
      @requests << [@host, req]
      item = @replies.shift
      code, body, headers = item.is_a?(Array) && item.first.is_a?(Integer) ? item : [200,item,{}]
      response = Net::HTTPResponse::CODE_TO_OBJ.fetch(code.to_s).new('1.1',code.to_s,'test')
      response.instance_variable_set(:@read,true)
      headers&.each { |k,v| response[k]=v }
      response.body = body.is_a?(String) ? body : JSON.generate(body)
      response
    end
  end

  def exercise(slug, replies, verbs, credentials={}, &block)
    klass = Certificates.send(:registry).fetch(slug)
    config = klass::FIELDS.to_h { |f| [f, CREDS.fetch(f,'123')] }.merge(credentials)
    env = "YSNP_DNS_#{slug.upcase}_HOST"
    old = ENV[env]
    ENV[env] = {"edgedns"=>"demo.akamaiapis.net","cloudxns"=>"www.cloudxns.net"}.fetch(slug,"panel.example.test")
    requests = []
    factory = lambda do |host,port,proxy|
      assert_equal 443, port
      assert_nil proxy
      Connection.new(requests,replies,host)
    end
    Net::HTTP.stub(:new,factory) do
      provider = klass.new(config)
      assert_raises(ArgumentError) { provider.create_txt('_acme-challenge.invalid.test', VALUE) }
      assert_raises(Certificates::OrderError) { provider.delete_txt('../invalid') }
      assert_empty requests
      owner = NAME.sub('example.test',config.fetch('zone'))
      receipt = provider.create_txt(owner, VALUE)
      assert_raises(Certificates::OrderError) { provider.delete_txt('forged') }
      assert_raises(Certificates::OrderError) { provider.create_txt(owner, VALUE) }
      provider.delete_txt(receipt)
      assert_raises(Certificates::OrderError) { provider.delete_txt(receipt) }
    end
    assert_empty replies
    assert_equal verbs.split, requests.map { |_,r| r.method }, slug
    assert requests.all? { |h,r| h && !h.empty? && r.path.start_with?('/') }
    assert requests.any? { |_,r| (r.path+r.body.to_s).include?(VALUE) }, slug
    block&.call(*requests.map(&:last))
  ensure
    ENV[env] = old if env
  end

  def test_record_identifiers
    exercise('timeweb',[{'dns_record'=>{'id'=>42}},''],'POST DELETE') do |add,del|
      assert_equal "/api/v2/domains/#{NAME}/dns-records/42",del.path
      assert_equal 'Bearer token',add['Authorization']
    end
    exercise('hostingnl',[{'success'=>true,'data'=>[{'id'=>'42'}]},{'success'=>true}],'POST DELETE') do |add,del|
      assert_equal 'key',add['API-TOKEN']
      assert_equal [{'id'=>'42'}],JSON.parse(del.body)
    end
    exercise('njalla',[{'result'=>{'id'=>'42'}},{'result'=>{}}],'POST POST') do |add,del|
      assert_equal 'Njalla token',add['Authorization']
      assert_equal 'remove-record',JSON.parse(del.body)['method']
    end
    exercise('easydns',[{'data'=>{'id'=>52}},''],'PUT DELETE') { |_,d| assert_equal '/zones/records/example.test/52?format=json',d.path }
    exercise('dnspod',[{'status'=>{'code'=>'1'},'record'=>{'id'=>'83'}},{'status'=>{'code'=>'1'}}],'POST POST') do |_,d|
      assert_equal '83',URI.decode_www_form(d.body).to_h['record_id']
    end
    exercise('active24',['',{'totalRecords'=>1,'data'=>[{'type'=>'TXT','name'=>REL,'content'=>VALUE,'id'=>'12'}]},''],'POST GET DELETE') do |add,_,del|
      assert_match(/\ABasic /,add['Authorization'])
      assert_equal '/v2/service/33/dns/record/12',del.path
    end
  end

  def test_value_scoped_changes
    exercise('cdmon',[{'status'=>'ok'}]*2,'POST POST') { |_,d| assert_equal VALUE,JSON.parse(d.body).dig('data','value') }
    exercise('corenetworks',[{'token'=>'bearer'},'', '']*2,'POST POST POST POST POST POST') do |_,a,b,_,d,e|
      assert_equal a.body,d.body
      assert_equal b.path,e.path
      assert_equal 'Bearer bearer',d['Authorization']
    end
    exercise('regru',[{'result'=>'success','answer'=>{'domains'=>[{'result'=>'success'}]}}]*2,'POST POST') do |_,d|
      assert_equal VALUE,JSON.parse(URI.decode_www_form(d.body).to_h['input_data'])['content']
    end
    exercise('zoneedit',['<SUCCESS CODE="200">']*2,'GET GET') { |_,d| assert_includes d.path,'txt-delete.php?' }
    exercise('googledomains',[{'records'=>[{'digest'=>VALUE}]},{'records'=>[]}],'POST POST') do |_,d|
      assert_equal VALUE, JSON.parse(d.body).dig('recordsToRemove',0,'digest')
    end
    exercise('transip',[{'token'=>'t'},'']*2,'POST POST POST DELETE') do |auth,add,_,del|
      assert KEY.verify('SHA512',auth['Signature'].unpack1('m0'),auth.body)
      assert_equal add.body,del.body
    end
  end

  def test_single_owner_services
    exercise('ddnss',['Updated 1 hostname.']*2,'GET GET') { |_,d| assert_includes d.path,'txtm=2' }
    exercise('domainoffensive',[{'success'=>true}]*2,'GET GET') { |_,d| assert_includes d.path,'action=delete' }
    exercise('he-ddns',['good'],'POST')
    exercise('duckdns',['OK']*2,'GET GET',{'zone'=>'example.duckdns.org'}) { |_,d| assert_includes d.path,'clear=true' }
    exercise('rcode0',[{'status'=>'ok'}]*2,'PATCH PATCH') { |_,d| assert_equal 'delete',JSON.parse(d.body).first['changetype'] }
    exercise('joker',['OK']*2,'POST POST') { |_,d| assert_equal '',URI.decode_www_form(d.body).to_h['value'] }
  end

  def test_signed_changes
    exercise('constellix',[[{'id'=>11}],{}],'POST DELETE') do |a,d|
      assert_match(/\Akey:.*:\d+\z/,a['x-cns-security-token'])
      assert_equal '/v1/domains/44/records/txt/11',d.path
    end
    exercise('aliyun',[{'RecordId'=>'34','RequestId'=>'x'},{'RequestId'=>'y'}],'POST POST') do |a,d|
      assert_includes a.body,'Signature='
      assert_includes d.body,'Action=DeleteDomainRecord'
    end
    %w[edgeone tencentcloud].each do |slug|
      exercise(slug,[{'Response'=>{'RequestId'=>'r','RecordId'=>'123'}}]*2,'POST POST') do |a,d|
        assert_match(/\ATC3-HMAC-SHA256 /,a['Authorization'])
        assert_equal slug=='edgeone' ? 'DeleteDnsRecords' : 'DeleteRecord',d['X-TC-Action']
      end
    end
  end

  def test_panels
    exercise('acmedns',[{'txt'=>VALUE}],'POST') { |a| assert_equal 'alice',a['X-Api-User'] }
    exercise('plesk',%w[add_rec del_rec].map { |op| "<#{op}><result><status>ok</status><id>88</id></result></#{op}>" },'POST POST') do |_,d|
      assert_includes d.body,'<filter><id>88</id></filter>'
    end
    exercise('ispconfig',['session','42',true,'session',1,true].map { |v| {'code'=>'ok','response'=>v} },'POST POST POST POST POST POST') do |*reqs|
      assert_equal '42',JSON.parse(reqs[4].body)['primary_id']
    end
    exercise('directadmin',['error=0']*2,'POST POST') { |_,d| assert_includes d.body,'txtrecs0=' }
    b64 = ->(v) { [v].pack('m0') }
    soa = {'record_type'=>'SOA','dname_b64'=>b64.call('example.test.'),'data_b64'=>['','',b64.call('43')]}
    txt = {'record_type'=>'TXT','dname_b64'=>b64.call(NAME+'.'),'data_b64'=>[b64.call(VALUE)],'line_index'=>48}
    exercise('cpanel',[[soa],{},[soa,txt],{}].map { |v| {'status'=>1,'data'=>v} },'GET GET GET GET') do |_,_,_,del|
      assert_includes del.path,'remove=48'
    end
  end
  def test_hosting_and_zone_records
    exercise('ip-projects',['',''],'POST POST') do |a,d|
      assert_equal '/v1/dns/acme/remove',d.path
      assert_equal a.body,d.body
    end
    exercise('isset',[{}, {'name'=>NAME,'content'=>VALUE,'type'=>'TXT','id'=>19},''],'POST GET DELETE') do |_,_,d|
      assert_equal '/api/dnsRecord/19',d.path
    end
    exercise('lws',[{},[{'name'=>REL,'type'=>'TXT','value'=>VALUE,'id'=>'32'}],{}],'POST GET DELETE') do |_,_,d|
      assert_equal 32,JSON.parse(d.body)['id']
    end
    success = {'status'=>'SUCCESS'}
    row = {'sld'=>REL,'type'=>'TXT','target'=>VALUE,'id'=>33}
    exercise('mchost24',[success,success.merge('data'=>{'records'=>[row]}),success],'POST GET DELETE') do |_,_,d|
      assert_equal '/api/v1/domain/44/dns/33',d.path
    end
    replies = %w[dns-row-add dns-domain-commit dns-rows-list dns-row-delete dns-domain-commit].map do |command|
      {'response'=>{'command'=>command,'code'=>1000,'data'=>{'row'=>[{'name'=>REL,'rdtype'=>'TXT','rdata'=>VALUE,'ID'=>'77'}]}}}
    end
    exercise('wedos',replies,'POST POST POST POST POST') do |*requests|
      assert_equal '77',JSON.parse(URI.decode_www_form(requests[3].body).to_h['request']).dig('request','data','row_id')
    end
  end

  def test_dedicated_rrsets
    quoted = JSON.generate(VALUE)
    exercise('desec',[{}, {'records'=>[quoted]},''],'POST GET DELETE') do |a,_,d|
      assert_equal 'Token token',a['Authorization']
      assert_equal "/api/v1/domains/example.test/rrsets/#{REL}/TXT/",d.path
    end
    exercise('leaseweb',[{}, {'content'=>[VALUE]},''],'POST GET DELETE') do |_,_,d|
      assert_equal "/hosting/v2/domains/example.test/resourceRecordSets/#{NAME}./TXT",d.path
    end
    exercise('nsone',[{}, {'answers'=>[{'answer'=>[VALUE]}]},''],'PUT GET DELETE') { |a,_,d| assert_equal a.path,d.path }
    exercise('gcore',[[404,{}],{}, {'resource_records'=>[{'content'=>[VALUE]}]},''],'GET PUT GET DELETE') do |_,a,_,d|
      assert_equal 'APIKey key',a['Authorization']
      assert_equal a.path,d.path
    end
    record = {'name'=>REL,'type'=>'TXT','records'=>[{'content'=>VALUE}]}
    exercise('hostinger',[[],{},[record],{}],'GET PUT GET DELETE') do |_,a,_,d|
      assert_equal false,JSON.parse(a.body)['overwrite']
      assert_equal REL,JSON.parse(d.body).dig('filters',0,'name')
    end
    record['name'] = NAME+'.'
    record['records'].first['content'] = quoted
    exercise('rockenstein',[{'rrsets'=>[]},'',{'rrsets'=>[record]},''],'GET PATCH GET PATCH') do |_,_,_,d|
      assert_equal 'DELETE',JSON.parse(d.body)['changetype']
    end
    login = {'payload'=>{'accessToken'=>'ticket'}}
    exercise('hosterby',[login,{},login,{'payload'=>{'records'=>[record]}},{}],'POST POST POST GET DELETE') do |_,a,_,_,d|
      assert_equal 'ticket',a['Access-Token']
      assert_equal a.path+'/'+NAME+'.',d.path
    end
    auth = [201,{}, {'X-Subject-Token'=>'ticket'}]
    exercise('selectelv2',[auth,{'id'=>'id42'},auth,record,''],'POST POST POST GET DELETE') do |_,a,_,_,d|
      assert_equal 'ticket',a['X-Auth-Token']
      assert_equal a.path+'/id42',d.path
    end
  end

  def test_signed_changes
    token = {access_token: 'oauth'}
    exercise('azure',[token,{etag:'v1'},token,''],'POST PUT POST DELETE') do |_,add,_,remove|
      assert_equal '*',add['If-None-Match']
      assert_equal 'v1',remove['If-Match']
    end
    exercise('google',[token,{status:'pending'}]*2,'POST POST POST POST') do |_,add,_,remove|
      assert_equal JSON.parse(add.body)['additions'],JSON.parse(remove.body)['deletions']
    end
    exercise('route53',['<ChangeResourceRecordSetsResponse/>']*2,'POST POST') do |add,del|
      assert_includes add['Authorization'],'us-east-1/route53/aws4_request'
      assert_equal add.body.sub('CREATE','DELETE'),del.body
    end
    exercise('oci',[{},{}],'PATCH PATCH',{'region'=>'us-ashburn-1'}) do |add,del|
      assert_equal add.body.sub('ADD','REMOVE'),del.body
    end
    exercise('edgedns',['',{rdata:[VALUE]},''],'POST GET DELETE')
    exercise('baidu',[{},{records:[{rr:REL,type:'TXT',value:VALUE,id:4}]},{}],'POST GET DELETE')
    exercise('cloudxns',[{code:1},{code:1,data:[{host:REL,type:'TXT',value:VALUE,record_id:3}]},{code:1}],'POST GET DELETE')
  end

  def test_cookie_and_record_sessions
    login = [200,{code:1000},{'Set-Cookie'=>'session=test; Secure'}]
    exercise('inwx',[login,{code:1000,resData:{id:42}},login,{code:1000}],'POST POST POST POST') do |_,add|
      assert_equal 'session=test',add['Cookie']
    end
    ok = {succeeded:true}
    entries = [{name:REL,type:'TXT',content:VALUE,id:8}]
    exercise('hover',['',ok,ok,'',ok,{domains:[{domain_name:'example.test',entries:entries}]},ok],'GET POST POST GET POST GET DELETE')
    exercise('firstdomains',['',{},'',{rows:[{cell:[4,NAME,'TXT',VALUE]}]},{}],'POST POST POST POST POST')
    empty = {records:[]}
    full = {records:[{host:REL,type:'TXT',ttl:600,rdata:VALUE}]}
    valid = {report:{isValid:true}}
    exercise('eurodns',[empty,valid,empty,{},full,valid,full,{}],'GET POST GET PUT GET POST GET PUT')
    beget = ->(result) { {status:'success',answer:{status:'success',result:result}} }
    exercise('beget',[beget.call({set_type:1,records:{}}),beget.call(true),
                      beget.call({set_type:1,records:{TXT:[{txtdata:VALUE}]}}),beget.call(true)],'POST POST POST POST')
  end

  def test_xml_apis
    ok = '<response><status>success</status></response>'
    rr = %(<rr id="5"><name>#{REL}</name><type>TXT</type><txt><string>#{VALUE}</string></txt></rr>)
    auth = {access_token:'token'}
    exercise('nicru',[auth,ok,ok,auth,ok.sub('</response>',rr+'</response>'),ok,ok],'POST PUT POST POST GET DELETE POST')
    ok = '<methodResponse><params><param><value><string>OK</string></value></param></params></methodResponse>'
    members = {type:'TXT',rdata:VALUE,record_id:8}.map { |k,v| "<member><name>#{k}</name><value><string>#{v}</string></value></member>" }.join
    exercise('loopia',[ok,ok.sub('<string>OK</string>',"<array><data><value><struct>#{members}</struct></value></data></array>"),ok],'POST POST POST')
    ok = '<return><item><key>ReturnString</key><value>TRUE</value></item></return>'
    fields = {record_data:VALUE,record_type:'TXT',record_name:REL,record_id:7}.map { |k,v| "<item><key>#{k}</key><value>#{v}</value></item>" }.join
    list = ok.sub('</return>',"<item><key>ReturnInfo</key><value><item>#{fields}</item></value></item></return>")
    exercise('kas',[ok,list,ok],'POST POST POST')
    empty = '<ApiResponse Status="OK"><DomainDNSGetHostsResult IsUsingOurDNS="true"></DomainDNSGetHostsResult></ApiResponse>'
    full = empty.sub('</Domain',%(<host Name="#{REL}" Type="TXT" Address="#{VALUE}" TTL="300"/></Domain))
    ok = '<ApiResponse Status="OK"><DomainDNSSetHostsResult IsSuccess="true"/></ApiResponse>'
    exercise('namecheap',[empty,empty,ok,full,full,ok],'POST POST POST POST POST POST')
  end

  def test_web_panel_readback
    empty = '<div id="dns_main_content"><table></table></div>'
    row = %(<tr class="dns_tr" id="3"><td/><td/><td>#{NAME}</td><td>TXT</td><td/><td/><td data="&quot;#{VALUE}&quot;"></td></tr>).gsub('<td/>','<td></td>')
    full = empty.sub('</table>',row+'</table>')
    exercise('he',['','',empty,'',full,'','',full,'',empty],'GET POST GET POST GET GET POST GET POST GET')
    empty = '<table></table>'
    full = %(<table><tr><td><input value="8"></td><td><a>#{NAME}</a></td><td>TXT</td></tr></table>)
    edit = %(<input name="address" value="#{VALUE}">)
    exercise('freedns',['',empty,'',full,edit,'',full,edit,'',empty],'POST POST POST POST GET POST POST GET POST POST')
    login = [302,'',{'Location'=>'/apps/CustomerService?sessionID=abc'}]
    empty = '<form><input name="action_change_txt_records" value="Save"></form>'
    full = empty.sub('</form>',%(<select name="type"><option selected value="TXT"></option></select><input name="prefix" value="#{REL}"><textarea name="value">#{VALUE}</textarea></form>))
    exercise('strato',['',login,empty,'',full,'',login,full,'',empty],'GET POST GET POST GET GET POST GET POST GET')
  end

  def test_multi_and_hetzner
    config = {'example.test'=>{provider:'timeweb',credentials:{api_token:'wrong'}},
              'www.example.test'=>{provider:'hetzner',credentials:{api_token:'right'}}}
    exercise('dnsmulti',[{action:{id:1,status:'success'}}]*2,'POST POST',
             {'routes_json'=>JSON.generate(config),'zone'=>'example.test'}) do |add,del|
      assert_equal 'Bearer right',add['Authorization']
      assert_includes del.path,'remove_records'
    end
    assert_raises(ArgumentError) { Certificates::DNSMulti.new('routes_json'=>JSON.generate('example.test'=>{provider:'dnsmulti',credentials:{}})) }
  end

  def test_rfc2136
    require 'dnsruby'
    require 'socket'
    require 'timeout'
    old = ENV['YSNP_DNS_RFC2136_SERVER']
    ENV['YSNP_DNS_RFC2136_SERVER'] = '127.0.0.1'
    server = TCPServer.new('127.0.0.1',0)
    build = Dnsruby::Resolver.method(:new)
    local = ->(options) { build.call(options.merge(port: server.addr[1])) }
    secret = [SecureRandom.random_bytes(32)].pack('m0')
    thread = Thread.new do
      2.times.map do
        peer = server.accept
        begin
          query = Dnsruby::Message.decode(peer.read(peer.read(2).unpack1('n')))
          raise 'Unsigned update' unless query.tsig
          response = Dnsruby::Message.new
          response.header.id = query.header.id
          response.header.opcode = query.header.opcode
          response.header.qr = true
          response.add_question(query.question.first)
          signer = Dnsruby::RR.create(name: 'update.example.test',type: 'TSIG',ttl: 0,klass: 'ANY',
                                      algorithm: 'hmac-sha256',fudge: 300,key: secret,error: 0)
          signer.apply(response,query)
          bytes = response.encode
          peer.write([bytes.bytesize].pack('n')+bytes)
          query.authority.first
        ensure
          peer.close
        end
      end
    end
    updates = Timeout.timeout(10) do
      Dnsruby::Resolver.stub(:new,local) do
        provider = Certificates::DNSRfc2136.new('zone'=>'example.test','key_name'=>'update.example.test','secret'=>secret)
        provider.delete_txt(provider.create_txt(NAME,VALUE))
      end
      thread.value
    end
    assert_equal %w[IN NONE],updates.map { |rr| rr.klass.to_s }
    assert_equal [[VALUE],[VALUE]],updates.map(&:strings)
  ensure
    ENV['YSNP_DNS_RFC2136_SERVER'] = old
    thread&.kill&.join
    server&.close
  end

  def test_catalog
    slugs = Dir[File.expand_path('../providers/dns/*.rb',__dir__)].map { |file| File.basename(file,'.rb') }
    assert_equal 90, slugs.size
    assert_empty slugs - Certificates.providers.keys
    slugs.each do |slug|
      klass = Certificates.send(:registry).fetch(slug)
      next unless klass < Certificates::NativeDNS
      assert_raises(ArgumentError) { klass.new({}) }
      next unless klass::FIELDS.include?('exclusive')
      assert_raises(ArgumentError) { klass.new(klass::FIELDS.to_h { |f| [f, f == 'zone' ? 'example.test' : 'no'] }) }
    end
  end

  def test_refuse_unrelated_records_and_redirects
    conf = {'api_user'=>'user','client_ip'=>'192.0.2.1'}.merge(CREDS)
    replies = ['<ApiResponse Status="OK"><DomainDNSGetHostsResult IsUsingOurDNS="true"><host Name="@" Type="A" TTL="300" Address="192.0.2.1"/></DomainDNSGetHostsResult></ApiResponse>',
               [302,'',{'Location'=>'https://other.invalid/'}]]
    requests = []
    Net::HTTP.stub(:new,->(host,*) { Connection.new(requests,replies,host) }) do
      2.times { assert_raises(Certificates::OrderError) { Certificates::DNSNamecheap.new(conf).create_txt(NAME,VALUE) } }
    end
    assert_equal ['api.namecheap.com']*2,requests.map(&:first)
    assert requests.all? { |_,r| !r.body.include?('setHosts') }
  end

  def test_bce_header_signature
    exercise('baidu',[{},{records:[{rr:REL,type:'TXT',value:VALUE,id:5}]},{}],'POST GET DELETE') do |*requests|
      requests.each do |req|
        date = req['x-bce-date']
        prefix = "bce-auth-v1/123/#{date}/1800"
        payload = OpenSSL::Digest::SHA256.hexdigest(req.body.to_s)
        canonical = "#{req.method}\n#{req.path}\n\ncontent-type:application%2Fjson\nhost:dns.baidubce.com\nx-bce-content-sha256:#{payload}\nx-bce-date:#{date.gsub(':','%3A')}"
        key = OpenSSL::HMAC.hexdigest('SHA256','123',prefix)
        assert_equal OpenSSL::HMAC.hexdigest('SHA256',key,canonical),req['Authorization'].split('/').last
      end
    end
  end

  def test_oci_signed_headers
    exercise('oci',[{},{}],'PATCH PATCH',{'region'=>'us-ashburn-1','zone_id'=>'ocid1.dnszone.oc1..demo'}) do |*requests|
      requests.each do |req|
        digest = [OpenSSL::Digest::SHA256.digest(req.body)].pack('m0')
        expected = ["(request-target): patch #{req.path}",'host: dns.us-ashburn-1.oraclecloud.com',
                    "date: #{req['date']}",'content-type: application/json',"content-length: #{req.body.bytesize}",
                    "x-content-sha256: #{digest}"].join("\n")
        sig = req['Authorization'].split('signature="').last.delete_suffix('"').unpack1('m0')
        assert KEY.public_key.verify('SHA256',sig,expected)
      end
    end
  end
end
