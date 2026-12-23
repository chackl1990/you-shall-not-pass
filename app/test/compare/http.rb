# frozen_string_literal: true
# Requires a trusted local NPM v2.17.1 checkout. Only the Liquid tags used by
# these fixtures are implemented. Unsupported expressions abort the comparison.
require_relative '../../lib/app'
require_relative '../../lib/access_listener'
require 'net/http'
require 'tmpdir'
require 'timeout'
ROOT=File.expand_path(ENV.fetch('NPM_SOURCE'))
T=File.join(ROOT,'backend/templates')
FLAGS = {
  'enabled'=>true,'ipv6'=>false,'use_default_location'=>true,'certificate'=>true,
  'certificate and certificate_id > 0'=>true, 'certificate.provider == "letsencrypt"'=>false,
  'hsts_enabled == 1 or hsts_enabled == true'=>false, 'hsts_subdomains == 1 or hsts_subdomains == true'=>false,
  'http2_support == 1 or http2_support == true'=>false, 'block_exploits == 1 or block_exploits == true'=>false,
  'caching_enabled == 1 or caching_enabled == true'=>false,'trust_forwarded_proto == true'=>false
}.freeze
def render(file,h)
  flags=FLAGS.merge('ssl_forced == 1 or ssl_forced == true'=>h['force'],'preserve_path == 1 or preserve_path == true'=>h['preserve_path'])
  states=[true]
  result=File.read(File.join(T,file)).split(/(\{%.*?%\}|\{\{.*?\}\})/).map do |token|
    case token
    when /\{% if (.*?) -?%\}/ then states << flags.fetch($1); ''
    when /\{% else -?%\}/ then states[-1]=!states[-1]; ''
    when /\{% endif -?%\}/ then states.pop; ''
    else
      next '' unless states.all?
      case token
      when /\{% include "(.+?)" %\}/ then render($1,h)
      when /\{\{ domain_names \| join: ".+?" \}\}/ then h.fetch('domain')
      when /\{\{ (.*?) \}\}/ then h.fetch($1).to_s
      when /\{%|\{\{/ then raise token
      else token
      end
    end
  end.join
  raise file unless states==[true]
  result
end
Dir.mktmpdir('compare-http-') do |dir|
  used=%w[app public checks status ahttp ahttps bhttp bhttps management metrics].to_h { |name| [name,TCPServer.new('127.0.0.1',0)] }
  ports=used.transform_values { |s| s.local_address.ip_port }
  used.each_value(&:close)
  ENV.update('NRG_PUMA_PORT'=>ports['app'].to_s, 'NRG_PUBLIC_PORT'=>ports['public'].to_s,
             'NRG_CHECK_PORT'=>ports['checks'].to_s, 'NRG_STATUS_PORT'=>ports['status'].to_s, 'NRG_IPV6'=>'0')
  if ENV['YSNP_CONTAINER']
    ENV.delete('NRG_PUBLIC_PORT')
    ENV.delete('NRG_CHECK_PORT')
  end
  Store.setup(dir)
  [Gate,Identity,Access,Certificates].each(&:setup)
  cert = Certificates.issue('type'=>'self_signed','domains'=>['*.example.test'])
  chain,key=Certificates.paths(cert['id'])
  tasks=[]
  add = lambda do |type,scheme='http',code=302,target='target.example.test:8443/path',preserve=false,force=false|
    idx=tasks.size+1
    domain="case#{idx}.example.test"
    ref={'domain'=>domain,'forward_domain_name'=>target,'id'=>idx,'advanced_config'=>'',
         'forward_scheme'=>scheme,'forward_http_code'=>code,'preserve_path'=>preserve,'force'=>force,
         'certificate_id'=>cert['id']}
    Store.save('hosts',{'enabled'=>true,'type'=>type,'domains'=>[domain],'preserve_path'=>preserve,
                        'force_ssl'=>force,'redirect_code'=>code,'redirect_url'=>"#{scheme}://#{target}",
                        'certificate_id'=>cert['id'],'login'=>'none'})
    tasks << [type,ref]
  end
  [301,302,303,307,308].product(%w[http https $scheme],[false,true]).each do |code,scheme,preserve|
    add.call('redirect',scheme,code,'target.example.test:8443/path',preserve)
  end
  add.call('dead')
  add.call('redirect','https',302,'target.example.test/path/',true)
  add.call('redirect','https',302,'target.example.test',true,true)
  add.call('dead','https',302,'target.example.test',false,true)
  refdir="#{dir}/ref"; gatedir=Proxy.directory
  RuntimeDirectory.prepare_nginx(Store.data)
  FileUtils.mkdir_p([refdir,"#{refdir}/logs","#{refdir}/nginx/custom","#{gatedir}/empty"])
  force=File.read("#{ROOT}/docker/rootfs/etc/nginx/conf.d/include/force-ssl.conf")
  ref = tasks.map do |type,record|
    render(type=='redirect' ? 'redirection_host.conf' : 'dead_host.conf',record)
      .gsub('include conf.d/include/force-ssl.conf;',force)
      .gsub(%r{/data/custom_ssl/npm-\d+/fullchain.pem},chain).gsub(%r{/data/custom_ssl/npm-\d+/privkey.pem},key)
      .gsub('/data/',"#{refdir}/")
  end.join("\n")
  conf=<<~NGINX
    worker_processes 1;
    pid #{refdir}/pid;
    events {}
    http {
      log_format standard '$request $status';
      access_log off;
      client_body_temp_path #{refdir}/body;
      proxy_temp_path #{refdir}/proxy;
      fastcgi_temp_path #{refdir}/fastcgi;
      uwsgi_temp_path #{refdir}/uwsgi;
      scgi_temp_path #{refdir}/scgi;
      #{ref}
    }
  NGINX
  pids=[]
  begin
    checks = AccessListener.new
    public_worker = PortalProcess.new(public_socket: File.join(Store.data, 'run', 'public.sock'))
    [['a',refdir,conf],['b',gatedir,Proxy.preview]].each do |prefix,path,text|
      text=text.gsub(/listen (80|443|81|82)(?=\s|;)/) { "listen 127.0.0.1:#{ports.fetch({'80'=>"#{prefix}http",'443'=>"#{prefix}https",'81'=>'management','82'=>'metrics'}[$1])}"}
      raise 'Non-loopback listener' if text.gsub(/#.*$/, "").scan(/listen (\S+)/).flatten.any? { |s| !s.start_with?('127.0.0.1:') }
      File.write("#{path}/nginx.conf",text)
      binary = prefix == 'a' ? ENV.fetch('NPM_REFERENCE_BINARY', 'angie') : 'angie'
      command=[binary,'-e','stderr','-p',"#{path}/",'-c','nginx.conf']
      raise 'invalid config' unless system(*command,'-t')
      pids << spawn(*command,'-g','daemon off;')
    end
    sleep 0.3
    total=0; mismatches=[]
    tasks.each do |type,record|
      # HTTP, TLS and encoded query+path checks. No request follows a redirect.
      %w[http https].product(['/','/test%20directory/a?part=b%2Fc&z=2']).each do |scheme,path|
        a,b = ['a','b'].map do |prefix|
          http=Net::HTTP.new(record['domain'],ports.fetch("#{prefix}#{scheme}"),nil)
          http.ipaddr='127.0.0.1'
          if scheme=='https'
            http.use_ssl=true
            http.verify_mode=OpenSSL::SSL::VERIFY_NONE
          end
          http.open_timeout=2; http.read_timeout=2
          r=http.get(path,{'Host'=>record['domain']})
          [r.code,r['Location']]
        end
        total+=1
        mismatches << [type,record['id'],scheme,path,a,b] if a!=b
      end
    end
    puts "total=#{total} matched=#{total-mismatches.length} mismatched=#{mismatches.length}"
    raise "First differences: #{mismatches.first(10).inspect}" unless mismatches.empty?
  ensure
    pids.each do |pid|
      Process.kill('TERM',pid) rescue nil
      Process.wait(pid)
    end
    public_worker&.stop
    checks&.stop
    Store.db.disconnect
  end
end
