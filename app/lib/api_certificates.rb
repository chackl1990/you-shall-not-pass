# frozen_string_literal: true

require 'net/http'

module ApiRoutes
  def api_certificates(selector, action, native:)
    return api_error(403) unless @actor['admin']
    raise ArgumentError if action && !selector.match?(/\A\d+\z/)
    case selector
    when 'dns-providers'
      return api_error(405) unless @req.get?
      return json(Certificates.providers.map do |id, metadata|
        template = metadata.fetch('fields').to_h { |key| [key,''] }
        {id:id, name:metadata.fetch('name'), credentials:JSON.pretty_generate(template)}
      end)
    when 'test-http'
      return api_error(405) unless @req.post?
      return api_http_challenge
    when 'validate'
      return api_error(405) unless @req.post?
      return api_validate_certificates
    end
    id = selector&.to_i
    row = Store.get('certificates',id) if id
    return api_error(404) if id && !row
    if @req.get? && !action
      return json(api_certificate(row,native)) if id
      records = api_filter(Store.all('certificates'),'name','domains')
      return json(records.map { |r| api_certificate(r,native) })
    end
    if @req.delete? && id && !action
      Management.delete('certificates',id,@actor)
      return json(true)
    end
    if @req.get? && action == 'download'
      # Private-key export requires explicit administrator opt-in and a fresh password.
      options = api_fields!(@req.GET, ['include_private_key'])
      private_key = options.fetch('include_private_key','false')
      raise ArgumentError unless %w[false true].include?(private_key)
      with_key = private_key == 'true'
      if with_key && !api_confirm_admin?
        return api_error(403)
      end
      bytes = Certificates.download(id,include_private_key:with_key)
      Management.audit(@actor,with_key ? 'Downloaded certificate and key' : 'Downloaded certificate',"certificates:#{id}")
      return [200,App::HEADERS.merge('content-type'=>'application/zip',
        'content-disposition'=>"attachment; filename=certificate-#{id}.zip"), [bytes]]
    end
    return api_error(405) unless @req.post? && (!id || action)
    result = case action
             when 'renew' then Certificates.renew(id)
             when 'revoke'
               params = api_fields!(api_payload,%w[confirm reason])
               raise ArgumentError unless params['confirm'] == true
               Certificates.revoke(id,reason:params.fetch('reason',0))
             when 'upload'
               files = api_certificate_files
               chain = api_chain(files)
               Certificates.replace(id, fullchain:chain, private_key:files['certificate_key']) { Proxy.apply }
             else api_create_certificate(native)
             end
    Management.audit(@actor, "Certificate #{action || 'created'}", "certificates:#{result.fetch('id')}")
    json(api_certificate(result,native),id ? 200 : 201)
  end

  def api_certificate(row,native)
    return row.slice('id','name','domains','type','status','expires_at') if native
    meta = {}
    if row['type'] == 'acme'
      meta = {'dns_challenge'=>!row['dns_provider'].to_s.empty?, 'dns_provider'=>row['dns_provider'],
              'propagation_seconds'=>row['propagation'], 'staging'=>row['staging']}
    end
    {'id'=>row['id'], 'nice_name'=>row['name'], 'domain_names'=>row['domains'],
     'provider'=>row['type'] == 'acme' ? 'letsencrypt' : 'other', 'meta'=>meta,
     'status'=>row['status'], 'expires_on'=>row['expires_at'] && Time.at(row['expires_at']).utc.iso8601}
  end

  def api_create_certificate(native)
    if native
      input = api_fields!(api_payload,%w[type name domains fullchain private_key email terms staging dns_provider dns_credentials propagation])
      api_boolean!(input.fetch('staging',true))
      input['staging'] = true unless input.key?('staging')
    else
      request = api_fields!(api_payload,%w[provider nice_name domain_names meta])
      meta = api_fields!(request.fetch('meta',{}),%w[dns_challenge dns_provider dns_provider_credentials propagation_seconds
                                                 certificate certificate_key letsencrypt_email letsencrypt_agree staging key_type])
      input = {'name'=>request.fetch('nice_name',''),'domains'=>request.fetch('domain_names',[])}
      case request['provider']
      when 'other'
        api_fields!(meta,%w[certificate certificate_key])
        if meta.empty?
          return Certificates.placeholder(name:input['name'],domains:input['domains'])
        end
        input.merge!('type'=>'import','fullchain'=>meta.fetch('certificate'),'private_key'=>meta.fetch('certificate_key'))
      when 'letsencrypt'
        raise ArgumentError if meta.key?('certificate') || meta.key?('certificate_key')
        raise ArgumentError unless meta.fetch('key_type','ecdsa') == 'ecdsa'
        input.merge!('type'=>'acme','email'=>meta.fetch('letsencrypt_email',@actor['email']),
                     'terms'=>api_boolean!(meta.fetch('letsencrypt_agree',false)),
                     'staging'=>api_boolean!(meta.fetch('staging',true)))
        if api_boolean!(meta.fetch('dns_challenge',false))
          input.merge!('dns_provider'=>meta.fetch('dns_provider'), 'dns_credentials'=>meta.fetch('dns_provider_credentials'),
                       'propagation'=>meta.fetch('propagation_seconds',60))
          raise ArgumentError if input['dns_provider'].to_s.empty?
        elsif meta['dns_provider'] || meta['dns_provider_credentials']
          raise ArgumentError
        end
      else raise ArgumentError
      end
    end
    raise ArgumentError unless input['domains'].is_a?(Array) && input['domains'].all? { |s| s.is_a?(String) }
    raise ArgumentError unless input.fetch('name','').is_a?(String)
    Certificates.issue(input)
  end

  def api_certificate_files
    if @req.media_type == 'multipart/form-data'
      raise ArgumentError unless @req.content_length.to_i.between?(1,1_048_576)
      files = @req.POST.transform_values do |value|
        value.is_a?(Hash) ? value.fetch(:tempfile).read(1_048_577) : value
      end
    else
      files = api_payload
    end
    api_fields!(files, %w[certificate certificate_key intermediate_certificate])
    raise ArgumentError if files.empty? || !files.values.all? { |v| v.is_a?(String) && v.bytesize.between?(1,1_048_576) }
    files
  end

  def api_chain(files)
    [files.fetch('certificate'),files['intermediate_certificate']].compact.join("\n")
  end

  def api_validate_certificates
    files = api_certificate_files
    result = {}
    if files['certificate']
      metadata = Certificates.validate_import(fullchain:api_chain(files), private_key:files['certificate_key'])
      result[:certificate] = metadata.slice('cn','issuer','dates')
    end
    if files['intermediate_certificate']
      extra = Certificates.validate_import(fullchain:files['intermediate_certificate'], intermediate:true)
      result[:intermediate_certificate] = extra.slice('cn','issuer','dates')
    end
    if files['certificate_key']
      Certificates.validate_key(files['certificate_key'])
      result[:certificate_key] = true
    end
    json(result)
  end

  # Internal routing test only. Never let a management request select a
  # network destination. It cannot establish external DNS or reachability.
  # Leave Puma capacity for the callback through Angie.
  HTTP_TEST = Mutex.new
  def api_http_challenge
    domains = api_fields!(api_payload,['domains']).fetch('domains')
    raise ArgumentError unless domains.is_a?(Array) && domains.length.between?(1,20)
    domains.each { |domain| raise ArgumentError unless domain.is_a?(String) && Access.dns?(domain) }
    return api_error(503) unless HTTP_TEST.try_lock
    begin
      http = Net::HTTP.new('127.0.0.1',Proxy.http_port,nil)
      http.open_timeout = http.read_timeout = 2
      results = domains.to_h do |name|
        token = SecureRandom.hex(32)
        nonce = SecureRandom.hex(32)
        response = HttpChallenge.with_token(name, token, nonce) do
          http.get(HttpChallenge::PREFIX + token, 'Host'=>name)
        end
        status = response.code == '200' ? (response.body == nonce ? 'ok' : 'other:Invalid response') : response.code
        [name,status]
      end
      json(results)
    ensure
      HTTP_TEST.unlock
    end
  rescue SystemCallError, IOError, Timeout::Error
    api_error(422)
  end
end
