# frozen_string_literal: true

# Run offline in a trusted clone. Accept the path of a protected local key;
# produce only the public attestation on stdout. Never commit the private key.
require 'open3'
require 'openssl'
require 'json'
require 'base64'
require 'digest/sha2'

abort 'Usage: ruby scripts/sign-app.rb COMMIT PRIVATE_KEY > COMMIT.json' unless ARGV.length == 2
commit, private_path = ARGV
abort 'Use an exact 40-character commit SHA' unless /\A[0-9a-f]{40}\z/.match?(commit)
def git(*args)
  data, error, status = Open3.capture3('git', *args, binmode:true)
  abort error unless status.success?
  data
end
files = {}
git('ls-tree', '-r', '-z', commit, '--', 'app').split("\0").each do |entry|
  meta, path = entry.split("\t", 2)
  mode, type, sha = meta.split(' ')
  abort "Not a regular source file: #{path}" unless %w[100644 100755].include?(mode) && type == 'blob'
  files[path.delete_prefix('app/')] = Digest::SHA256.hexdigest(git('cat-file', 'blob', sha))
end
abort 'No app files' if files.empty?
key = OpenSSL::PKey.read(File.binread(private_path))
abort 'Expected Ed25519 key' unless key.oid == 'ED25519'
payload = JSON.generate('repository'=>'chackl1990/you-shall-not-pass', 'commit'=>commit, 'files'=>files.sort.to_h)
puts JSON.generate('manifest'=>Base64.strict_encode64(payload), 'signature'=>Base64.strict_encode64(key.sign(nil,payload)))
