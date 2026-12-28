# frozen_string_literal: true

# Run from the repository root. Read only Git objects, never load the app.
require 'open3'
require 'openssl'
require 'json'
require 'base64'
require 'digest/sha2'

def git(*args)
  data, _, status = Open3.capture3('git', *args, binmode: true)
  abort "Cannot read Git object (#{args.first})" unless status.success?
  data
end

abort 'Usage: ruby scripts/sign-app.rb COMMIT PRIVATE_KEY_PATH_OR_--ci' unless ARGV.length == 2
commit, source = ARGV
abort 'Expected an exact commit SHA' unless /\A[0-9a-f]{40}\z/.match?(commit)
# Never pass the CI secret to Git, put it in argv or write it to disk.
pem = ENV.delete('YSNP_SIGNING_PRIVATE_KEY')&.dup
if source == '--ci'
  abort 'Missing production-signing secret YSNP_SIGNING_PRIVATE_KEY' if pem.to_s.strip.empty?
  abort 'Checkout differs from tested SHA' unless git('rev-parse', 'HEAD').strip == commit
else
  pem = File.binread(source)
end
begin
  key = OpenSSL::PKey.read(pem, '')
  public_key = OpenSSL::PKey.read(git('show', "#{commit}:dockerbuild/update-signing.pub"))
  abort 'Expected Ed25519 keys' unless key.oid == 'ED25519' && public_key.oid == 'ED25519'
  abort 'Signing key does not match dockerbuild/update-signing.pub' unless key.public_to_der == public_key.public_to_der
rescue OpenSSL::OpenSSLError, ArgumentError, NoMethodError
  abort 'Invalid signing key. Supply a complete unencrypted Ed25519 PEM.'
ensure
  pem.clear
end

files = {}
git('ls-tree', '-r', '-z', commit, '--', 'app').split("\0").each do |entry|
  meta, path = entry.split("\t", 2)
  abort 'Never commit the local gem cache' if path == 'app/gems' || path.start_with?('app/gems/')
  mode, type, sha = meta.split(' ')
  abort 'Expected regular application files' unless %w[100644 100755].include?(mode) && type == 'blob'
  files[path.delete_prefix('app/')] = Digest::SHA256.hexdigest(git('cat-file', 'blob', sha))
end
abort 'No app files' if files.empty?
payload = JSON.generate('repository'=>'chackl1990/you-shall-not-pass', 'commit'=>commit, 'files'=>files.sort.to_h)
abort 'Manifest exceeds update verifier limit' if payload.bytesize > 512 * 1024
begin
  signature = key.sign(nil, payload)
  abort 'Signature verification failed' unless public_key.verify(nil, signature, payload)
rescue OpenSSL::OpenSSLError
  abort 'Cannot sign application manifest with this key'
end
puts JSON.generate('manifest'=>Base64.strict_encode64(payload), 'signature'=>Base64.strict_encode64(signature))
