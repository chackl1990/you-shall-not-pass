# frozen_string_literal: true

class Certificates::DNSGoogle < Certificates::NativeDNS
  LABEL = 'Google Cloud DNS'
  FIELDS = %w[zone project managed_zone client_email private_key_base64 exclusive].freeze
  HOST = 'dns.googleapis.com'

  private

  def change(name, value, id)
    url = '/dns/v1/projects/' + record_id(c(:project)) + '/managedZones/' + record_id(c(:managed_zone)) + '/changes'
    rr = {name: name+'.', type: 'TXT', ttl: 300, rrdatas: [JSON.generate(value)]}
    result = api(:post, url, {(id ? 'deletions' : 'additions')=>[rr]}, {'Authorization'=>"Bearer #{access_token}"})
    check(%w[pending done].include?(result['status']))
  end

  def encode(data) = [data].pack('m0').tr('+/', '-_').delete('=')

  def access_token
    now = Time.now.to_i
    claims = {iss: c(:client_email), scope: 'https://www.googleapis.com/auth/ndev.clouddns.readwrite',
              aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 600}
    jwt = encode(JSON.generate(alg: 'RS256', typ: 'JWT')) + '.' + encode(JSON.generate(claims))
    key = OpenSSL::PKey::RSA.new(c(:private_key_base64).unpack1('m0'))
    form = {grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: jwt+'.'+encode(key.sign('SHA256', jwt))}
    api(:post, '/token', nil, {}, endpoint: 'oauth2.googleapis.com', form: form).fetch('access_token')
  end
end

Certificates.register('google', Certificates::DNSGoogle)
