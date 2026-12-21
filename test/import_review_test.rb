# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'

class ImportReviewTest < GateTest
  def setup
    super
    @old_dir = ENV['NPM_DIR']
    ENV['NPM_DIR'] = @root = File.join(@tmp,'legacy')
    FileUtils.mkdir_p(@root)
    @owner = Store.save('users','enabled'=>true,'admin'=>true,'username'=>'owner')
    @db = SQLite3::Database.new(File.join(@root,'database.sqlite'))
    @db.execute_batch <<~SQL
      CREATE TABLE proxy_host (id INTEGER,domain_names TEXT,forward_host TEXT,forward_port INTEGER,enabled INTEGER,certificate_id INTEGER,advanced_config TEXT,access_list_id INTEGER);
      INSERT INTO proxy_host VALUES (5,'["app.example.test"]','127.0.0.1',99,1,6,'',1),(6,'["deep.app.example.test"]','127.0.0.1',100,1,6,'',0);
      CREATE TABLE certificate (id INTEGER,provider TEXT,domain_names TEXT,meta TEXT);
      INSERT INTO certificate VALUES (6,'letsencrypt','["*.example.test"]','{"dns_provider":"cloudflare","dns_provider_credentials":"hidden-token-value"}');
      CREATE TABLE setting (id TEXT,value TEXT);
      INSERT INTO setting VALUES ('default-site','444');
      CREATE TABLE access_list (id INTEGER, name TEXT, satisfy_any INTEGER);
      INSERT INTO access_list VALUES (1,'Visitors',1);
      CREATE TABLE access_list_auth (id INTEGER, access_list_id INTEGER,username TEXT,password TEXT);
      INSERT INTO access_list_auth VALUES (1,1,'alice','xxx');
    SQL
  end

  def teardown
    @db.close
    ENV['NPM_DIR'] = @old_dir
    super
  end

  def test_missing_key_files_leave_reviewable_plans_and_no_credentials
    File.write(File.join(@root,'keys.json'),'invalid and ignored')
    preview = Migration.preview
    assert_empty Store.all('certificate_plans')
    assert_equal '444', preview['default_site']
    assert_equal 'cloudflare', preview['inventory'].first['dns_provider']
    assert_equal 2, preview['inventory'].first['references']
    assert_equal [false,true], preview['services'].map { |r| !!r['mismatch'] }
    assert_match(/signing keys/,preview['warnings'].join)
    report = Migration.import(preview.fetch('snapshot'))
    assert_equal preview['counts'],report['counts']
    refute_includes Store.db[:records].select_map(:payload).join,'hidden-token-value'
    assert_empty Store.all('certificates')
    hosts=Store.all('hosts')
    assert hosts.all? { |h| h['migration_blocked'] && !h['enabled'] }
    assert_equal :deny,Access.check(hosts.first,'192.0.2.1',scope:'hosts:1')
    refute Store.settings['default_site']
    Proxy.stub(:apply,true) do
      ImportReview.apply_default(report['id'],@owner)
      assert_equal '444',Store.settings['default_site']
    end
    plan=Store.all('certificate_plans').first
    cert=Certificates.issue('type'=>'self_signed','domains'=>plan['domains'])
    assert_raises(Management::Forbidden) { ImportReview.assign(plan['id'],cert['id'],{'admin'=>false}) }
    assert_equal 1,ImportReview.assign(plan['id'],cert['id'],@owner)
    left,right=Store.all('hosts')
    refute left['migration_blocked']
    assert_equal cert['id'],left['certificate_id']
    assert right['migration_blocked']
    assert_nil right['certificate_id']
    refute left['enabled']
    refute right['enabled']
    assert_equal 'basic',left['login']
    assert_equal :login,Access.check(left,'192.0.2.1',scope:'hosts:1')
    assert_raises(ArgumentError) { Management.validate_resource!('hosts',right.merge('enabled'=>true)) }
  end

  def test_masked_credentials_require_an_explicit_reset
    Migration.import
    row=Store.all('members').first
    refute row['enabled']
    assert row['npm_reset_required']
    refute Identity.matches?(row['password_hash'],'xxx')
    assert_raises(ArgumentError,Sequel::DatabaseError) do
      Management.save('members',{'id'=>row['id'],'enabled'=>true},@owner)
    end
    result=Management.save('members',{'id'=>row['id'],'enabled'=>true,
      'password_hash'=>Identity.password_hash('new-test-password')},@owner)
    refute result['npm_reset_required']
    assert result['enabled']
    assert_equal 1,Store.all('api_acls').size
    host=Store.all('hosts').first
    assert_equal Store.all('api_acls').first['id'],host['api_acl_id']
    assert_equal result['list_id'],host['user_list_ids'].first
  end

  def test_route_override_is_migrated_with_a_link_to_its_list
    @db.execute('ALTER TABLE proxy_host ADD COLUMN locations TEXT')
    location = {'access_list_id'=>1,'path'=>'/reports/','forward_host'=>'127.0.0.1','forward_port'=>100}
    @db.execute('UPDATE proxy_host SET locations=?, certificate_id=0 WHERE id=6',[JSON.generate([location])])
    Migration.import
    host=Store.all('hosts').last
    assert host['migration_blocked']
    assert_equal 'basic',host['locations'].first['access']['login']
    LocationPolicy.validate!(host)
    Proxy.stub(:apply,true) do
      reviewed=Management.save('hosts',{'id'=>host['id'],'review_import'=>true},@owner)
      refute reviewed['migration_blocked']
      selected=LocationPolicy.resolve(reviewed,LocationPolicy.selector(reviewed,1))
      assert_equal Store.all('api_acls').first['id'],selected['api_acl_id']
      assert_equal [Store.all('user_lists').first['id']],selected['user_list_ids']
    end
  end

  def test_review_binds_the_certificate_file_set
    report=Migration.preview
    path=File.join(@root,'letsencrypt/live/npm-6')
    FileUtils.mkdir_p(path)
    File.write(File.join(path,'fullchain.pem'),'not an actual certificate')
    assert_raises(ArgumentError) { Migration.import(report['snapshot']) }
    assert_empty Store.all('hosts')
    assert_empty Store.all('certificate_plans')
  end

  def test_legacy_cloudflare_header_requirement_adds_peer_verification
    text = "access_log off;\nif ($http_cf_connecting_ip = \"\") { return 403; }"
    @db.execute('UPDATE proxy_host SET advanced_config=? WHERE id=5',[text])
    @db.execute("UPDATE proxy_host SET advanced_config='#access_log off;' WHERE id=6")
    Migration.import
    a,b=Store.all('hosts')
    assert a['cloudflare_only']
    refute b['cloudflare_only']
    assert_includes a['npm_review_reasons'],'HTTP logging disabled by source'
    refute_includes b['npm_review_reasons'],'HTTP logging disabled by source'
    assert_equal false,a['access_log']
    refute_includes a['advanced'],'access_log'
    assert_includes a['advanced'],'http_cf_connecting_ip'
  end

  def test_cloudflare_zone_lookup_and_exact_cleanup
    provider=Certificates::Cloudflare.new('api_token'=>'example')
    assert Certificates::Cloudflare.new('api_token'=>'example','zone_id'=>'').send(:automatic?)
    assert Certificates::Cloudflare.new('api_token'=>'example','zone_id'=>'auto').send(:automatic?)
    assert_raises(ArgumentError) { Certificates::Cloudflare.new({}) }
    paths=[]
    provider.define_singleton_method(:request) do |method,path,**options|
      paths << [method,path]
      response = case path
                 when '/client/v4/zones?name=www.example.org&status=active' then []
                 when '/client/v4/zones?name=example.org&status=active' then [{'name'=>'example.org','status'=>'active','id'=>'zone'}]
                 when '/client/v4/zones/zone/dns_records' then {'id'=>'new-record'}
                 when '/client/v4/zones/zone/dns_records/new-record' then {}
                 else raise 'Unexpected API request'
                 end
      {'success'=>true,'result'=>response}
    end
    receipt=provider.create_txt('_acme-challenge.www.example.org','sample')
    provider.delete_txt(receipt)
    assert_equal [Net::HTTP::Get,Net::HTTP::Get,Net::HTTP::Post,Net::HTTP::Delete],paths.map(&:first)
    assert_raises(Certificates::OrderError) { provider.delete_txt('invalid') }
    assert_raises(Certificates::OrderError) { provider.delete_txt(['zone','../bad']) }
  end
end
