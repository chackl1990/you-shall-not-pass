# frozen_string_literal: true
# Standalone comparison against the NPM _access.conf rules, including the
# implicit deny. Synthetic addresses use a private loopback-only listener.
require 'tmpdir'
require 'net/http'
require 'socket'
require_relative '../../lib/migration'
require_relative '../../lib/access'

patterns = [
  [],
  [%w[allow 10.1.1.4], %w[deny 10.1.1.0/24], %w[allow 10.0.0.0/8], %w[deny all]],
  [%w[deny 2001:db8:1::1], %w[allow 2001:db8:1::/64], %w[deny 2001:db8::/32], %w[allow all]],
  [%w[allow 192.0.2.128/25],%w[deny 192.0.2.0/24],%w[allow 2001:db8::/32],%w[deny 2001:db8:1::1],%w[allow 10.0.0.0/8]],
  [%w[allow 0.0.0.0/0], %w[deny ::/0]],
  [%w[deny all],%w[allow 10.0.0.0/8],%w[allow ::/0]],
  [%w[allow 2001:db8:1::1/128], %w[deny 10.1.1.4], %w[deny 2001:db8:1::/64], %w[allow all]],
  [%w[allow 192.0.2.0/24],%w[deny 192.0.2.9],%w[deny 2001:db8:1::1],%w[allow 2001:db8:1::/64],%w[deny 2001:db8::/32]],
  [%w[deny 10.1.1.0/24]],
  [%w[deny 2001:db8:1::1], %w[allow 2001:db8::1],%w[allow 2001:db8:1::/64],%w[deny 2001:db8::/32],%w[allow ::/0], %w[allow 192.0.2.0/24]],
  [%w[allow ::ffff:192.0.2.0/120]],
  [%w[deny ::ffff:192.0.2.0/120], %w[allow all]],
  [%w[allow ::ffff:192.0.2.1], %w[deny all]],
]
ips=%w[::ffff:192.0.2.1 192.0.2.1 10.1.1.4 10.1.1.2 10.1.1.0 10.1.1.255 10.0.0.1 192.0.2.0 192.0.2.9 192.0.2.127 192.0.2.128 192.0.2.255 203.0.113.12 2001:db8::1 2001:db8:1::1 2001:db8:1::2 2001:db8:1:0:ffff:ffff:ffff:ffff 2001:db8:2::1 2001:db9:1::1 ::1 ::ffff:192.0.2.128]
Dir.mktmpdir('nginx-migration-') do |dir|
  ENV['NPM_DIR']=dir
  FileUtils.mkdir_p("#{dir}/data")
  Store.setup("#{dir}/gate")
  Access.setup
  path="#{dir}/data/database.sqlite"
  db=SQLite3::Database.new(path)
  db.execute_batch <<~SQL
   CREATE TABLE proxy_host (id INTEGER,domain_names TEXT,forward_host TEXT,forward_port INTEGER,access_list_id INTEGER);
   CREATE TABLE access_list (id INTEGER,name TEXT,satisfy_any INTEGER);
   CREATE TABLE access_list_client (id INTEGER PRIMARY KEY,access_list_id INTEGER,address TEXT,directive TEXT);
   CREATE TABLE access_list_auth (id INTEGER, access_list_id INTEGER, username TEXT, password TEXT);
  SQL
  File.write("#{dir}/auth", "example:{PLAIN}Example-test-password\n")
  File.write("#{dir}/ok","OK")
  port=TCPServer.open('127.0.0.1',0){|s| s.addr[1]}
  config = <<~CONF
    worker_processes 1;
    pid #{dir}/nginx.pid;
    error_log stderr crit;
    events {}
    http {
      access_log off;
      client_body_temp_path #{dir}/body;
      proxy_temp_path #{dir}/proxy;
      fastcgi_temp_path #{dir}/fastcgi;
      uwsgi_temp_path #{dir}/uwsgi;
      scgi_temp_path #{dir}/scgi;
      server {
       listen 127.0.0.1:#{port};
       set_real_ip_from 127.0.0.1;
       real_ip_header X-Real-IP;
  CONF
  cases=patterns.product([0,1],[false,true])
  cases.each_with_index do |(rules,any,auth),idx|
    id=idx+1
    db.execute("INSERT INTO proxy_host VALUES (?,?,?,?,?)",[id,["case#{id}.example"].to_json,"127.0.0.1",9000,id])
    db.execute("INSERT INTO access_list VALUES (?,?,?)",[id,"case#{id}",any])
    db.execute("INSERT INTO access_list_auth VALUES (?,?,?,?)",[id,id,"example","Example-test-password"]) if auth
    config << "location = /case#{id} { alias #{dir}/ok;\n"
    config << "auth_basic \"Authorization required\"; auth_basic_user_file #{dir}/auth;\n" if auth
    rules.each do |directive,value|
      db.execute("INSERT INTO access_list_client(access_list_id,address,directive) VALUES (?,?,?)",[id,value,directive])
      config << "#{directive} #{value};\n"
    end
    config << "deny all;\n" unless rules.empty?
    config << "satisfy #{any==1 ? 'any' : 'all'}; }\n"
  end
  db.close
  config << "}}"
  File.write("#{dir}/nginx.conf",config)
  original=File.binread(path)
  snapshot=Migration.preview
  report=Migration.import(snapshot.fetch('snapshot'))
  raise 'modified source!' unless original==File.binread(path)
  raise 'wrong counts' unless report['counts']['hosts']==cases.size
  pid=spawn(ENV.fetch('NPM_REFERENCE_BINARY', 'angie'),'-e','stderr','-p',dir,'-c',"#{dir}/nginx.conf",'-g','daemon off;')
  begin
    30.times do
      begin
        TCPSocket.open('127.0.0.1',port){|socket| socket.close}
        break
      rescue Errno::ECONNREFUSED
        sleep 0.05
      end
    end
    counts=Hash.new(0)
    errors=[]
    Net::HTTP.new('127.0.0.1',port,nil).start do |http|
      Store.all('hosts').each_with_index do |host,idx|
        raise 'enabled on import' if host['enabled']
        host['enabled']=true
        scope="hosts:#{host['id']}"
        valid=[nil,'wrong','Example-test-password'].to_h do |pw|
          [pw,pw && !!Identity.password_user(scope,host,'example',pw)]
        end
        ips.each do |ip|
          decision=Access.check(host,ip,scope:scope)
          valid.each do |pw,valid_pw|
            request=Net::HTTP::Get.new("/case#{idx+1}",'X-Real-IP'=>ip)
            request.basic_auth('example', pw) if pw
            actual=http.request(request).code.to_i
            gate={allow:200,deny:403,login:valid_pw ? 200 : 401}.fetch(decision)
            counts[[actual,gate]]+=1
            errors << [idx+1,ip,!pw.nil?,valid_pw,decision,actual,gate] if actual != gate
          end
        end
      end
    end
    puts "policies=#{cases.size} peers=#{ips.size} responses=#{counts.values.sum} mismatches=#{errors.size}"
    raise "First differences: #{errors.first(10).inspect}" unless errors.empty?
  ensure
    Process.kill('TERM',pid)
    Process.wait(pid)
    Store.db.disconnect
  end
end
