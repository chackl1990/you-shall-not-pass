# frozen_string_literal: true

# No user-supplied URLs or redirects. Each receipt belongs to one adapter
# instance and can only be used for the operation that created it.
class Certificates::NativeDNS < Certificates::DNSProvider
  def initialize(credentials)
    super
    zone
    if self.class::FIELDS.include?('exclusive') && credentials['exclusive'] != 'yes'
      raise ArgumentError, 'Reserve this DNS owner exclusively for ACME and set exclusive to yes'
    end
    @receipts = {}
  end

  def create_txt(name, value)
    relative_name(name)
    unless name.start_with?('_acme-challenge.') && Certificates::NAME.match?(name.delete_prefix('_acme-challenge.')) &&
           !name.include?('*') && /\A[A-Za-z0-9_-]{1,255}\z/.match?(value)
      raise ArgumentError, 'Invalid DNS challenge'
    end
    raise Certificates::OrderError, 'DNS update already in progress' unless @receipts.empty?
    id = change(name, value, nil)
    key = SecureRandom.hex(16)
    @receipts[key] = [name, value, id || true]
    key
  end

  def delete_txt(receipt)
    args = @receipts.fetch(receipt) { raise Certificates::OrderError, 'Invalid DNS receipt' }
    result = change(*args)
    @receipts.delete(receipt)
    result
  end

  private

  def c(field) = @credentials.fetch(field.to_s)
  def basic(user, password) = {'Authorization'=>"Basic #{["#{user}:#{password}"].pack('m0')}"}
  def check(ok)
    raise Certificates::OrderError, 'Provider rejected the DNS operation or returned an unexpected response' unless ok
  end

  def api(verb, path, body = nil, headers = bearer, **options)
    request({get: Net::HTTP::Get, post: Net::HTTP::Post, put: Net::HTTP::Put,
             patch: Net::HTTP::Patch, delete: Net::HTTP::Delete}.fetch(verb), path,
            body: body, headers: headers, **options)
  end

  def query(path, params) = path + '?' + URI.encode_www_form(params)
  def xml(body)
    require 'nokogiri'
    check(!body.include?('<!DOCTYPE'))
    doc = Nokogiri::XML(body) { |opts| opts.strict.nonet }
    check(!doc.internal_subset)
    doc.remove_namespaces!.root
  end

  def escape(value)
    require 'cgi/escape'
    CGI.escapeHTML(value.to_s)
  end

  def html(body)
    require 'nokogiri'
    Nokogiri::HTML(body) { |opts| opts.nonet }
  end

  # One HTTPS origin per session. Never follow a redirect with credentials.
  def session(verb, path, form=nil, json: nil, headers: {}, redirect: false)
    @cookies ||= {}
    meta = {}
    headers['Cookie'] = @cookies.map { |k,v| "#{k}=#{v}" }.join('; ') unless @cookies.empty?
    body = api(verb,path,json,headers,form: form,raw: true,response_headers: meta,capture_redirect: redirect)
    Array(meta['set-cookie']).each do |line|
      key,val = line.split(';',2).first.split('=',2)
      @cookies[key] = val if val
    end
    @location = meta.dig('location',0)
    body
  end

  def unique(rows, &block)
    matches = rows.select(&block)
    check(matches.one?)
    matches.first
  end
end

class Certificates::PanelDNS < Certificates::NativeDNS
  def initialize(credentials)
    super
    @endpoint = ENV.fetch("YSNP_DNS_#{self.class::SLUG.upcase}_HOST", '')
    unless Certificates::NAME.match?(@endpoint) && !@endpoint.include?('*') && @endpoint.bytesize <= 253
      raise ArgumentError, "Configure YSNP_DNS_#{self.class::SLUG.upcase}_HOST as an HTTPS hostname"
    end
  end

  private

  def api(*args, **opts) = super(*args, **opts, endpoint: @endpoint)
end

class Certificates::TencentDNS < Certificates::NativeDNS
  private

  def rpc(action, data)
    now = Time.now.utc
    day = now.strftime('%Y-%m-%d')
    service = self.class::HOST.split('.').first
    scope = "#{day}/#{service}/tc3_request"
    media = 'application/json; charset=utf-8'
    signed = 'content-type;host'
    body = JSON.generate(data)
    hash = OpenSSL::Digest::SHA256
    canonical = ["POST", "/", "", "content-type:#{media}\nhost:#{self.class::HOST}\n", signed, hash.hexdigest(body)].join("\n")
    string = ['TC3-HMAC-SHA256', now.to_i, scope, hash.hexdigest(canonical)].join("\n")
    key = [day, service, 'tc3_request'].reduce('TC3'+c(:secret_key)) { |k, part| OpenSSL::HMAC.digest('SHA256', k, part) }
    signature = OpenSSL::HMAC.hexdigest('SHA256', key, string)
    headers = {'X-TC-Action'=>action, 'X-TC-Version'=>service=='teo' ? '2022-09-01' : '2021-03-23',
               'X-TC-Timestamp'=>now.to_i.to_s,
               'Authorization'=>"TC3-HMAC-SHA256 Credential=#{c(:secret_id)}/#{scope}, SignedHeaders=#{signed}, Signature=#{signature}"}
    response = api(:post, '/', nil, headers, wire: body, media: media).fetch('Response')
    check(!response['Error'] && response['RequestId'])
    response
  end
end
