# frozen_string_literal: true

class Certificates::DNSGoogledomains < Certificates::NativeDNS
  LABEL = 'Google Domains ACME DNS (legacy)'
  FIELDS = %w[zone access_token].freeze
  HOST = 'acmedns.googleapis.com'

  private

  def change(name, value, id)
    body = {accessToken: c(:access_token), keepExpiredRecords: true}
    body[id ? :recordsToRemove : :recordsToAdd] = [{fqdn: name, digest: value}]
    r = api(:post, "/v1/acmeChallengeSets/#{zone}:rotateChallenges", body, {})
    check(!r['error'] && r.fetch('records', []).any? { |row| row['digest']==value } == !id)
  end
end

Certificates.register('googledomains', Certificates::DNSGoogledomains)
