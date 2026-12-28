# frozen_string_literal: true

# Run outside the app bundle. Use an isolated local remote and ephemeral keys.
require 'tmpdir'
require 'fileutils'
require 'open3'
require 'rbconfig'
require_relative '../app/lib/update_signature'

SIGN = File.expand_path('sign-app.rb', __dir__)
PUBLISH = File.expand_path('publish-signature.sh', __dir__)
KEY = OpenSSL::PKey.generate_key('ED25519')
PUBLIC = OpenSSL::PKey.read(KEY.public_to_pem)
UpdateSignature.define_singleton_method(:key) { PUBLIC }

def run(*args, ok: true, secret: nil)
  env = {'YSNP_SIGNING_PRIVATE_KEY'=>secret, 'GH_TOKEN'=>nil, 'GIT_CONFIG_NOSYSTEM'=>'1',
         'GIT_CONFIG_GLOBAL'=>'/dev/null', 'GIT_AUTHOR_NAME'=>'test', 'GIT_COMMITTER_NAME'=>'test',
         'GIT_AUTHOR_EMAIL'=>'test@example.invalid', 'GIT_COMMITTER_EMAIL'=>'test@example.invalid'}
  out, err, status = Open3.capture3(env, *args)
  abort 'Secret leaked in command output' if secret && (out+err).include?(secret)
  abort "Unexpected result for #{File.basename(args.first)}: #{err}" unless status.success? == ok
  abort 'Failed signing emitted a proof' if !ok && args.first == RbConfig.ruby && !out.empty?
  out
end

def sign(sha, key = KEY.private_to_pem, ok: true)
  run(RbConfig.ruby, SIGN, sha, '--ci', secret: key, ok: ok)
end

def publish(sha, proof, ok: true)
  File.binwrite('../proof.json', proof)
  run('bash', PUBLISH, sha, '../proof.json', ok: ok)
end

Dir.mktmpdir do |dir|
  Dir.chdir(dir) do
    run('git','init','--bare','remote.git')
    run('git','init','-b','main','work')
    Dir.chdir('work') do
      run('git','remote','add','origin',File.expand_path('../remote.git'))
      FileUtils.mkdir_p(%w[app/lib dockerbuild])
      File.write('app/lib/app.rb', "abort 'application must not run'")
      File.write('dockerbuild/update-signing.pub', KEY.public_to_pem)
      run('git','add','.')
      run('git','commit','-m','first')
      sha = run('git','rev-parse','HEAD').strip
      sign(sha,nil,ok:false)
      sign(sha,'invalid-test-pem',ok:false)
      sign(sha,OpenSSL::PKey.generate_key('ED25519').private_to_pem,ok:false)
      sign('main',ok:false)
      proof = sign(sha)
      File.binwrite('../offline.pem',KEY.private_to_pem)
      abort unless run(RbConfig.ruby,SIGN,sha,'../offline.pem') == proof
      hashes = UpdateSignature.verify(JSON.parse(proof),sha,['lib/app.rb'])
      abort unless hashes == {'lib/app.rb'=>Digest::SHA256.file('app/lib/app.rb').hexdigest}
      publish(sha,proof)
      tip = run('git','ls-remote','origin','refs/heads/update-signatures')
      publish(sha,proof)
      publish(sha,'different',ok:false)
      abort unless run('git','ls-remote','origin','refs/heads/update-signatures') == tip
      File.write('app/second','second')
      run('git','add','.')
      run('git','commit','-m','second')
      second = run('git','rev-parse','HEAD').strip
      sign(sha,ok:false)
      publish(second,sign(second))
      run('git','fetch','origin','refs/heads/update-signatures')
      paths = run('git','ls-tree','--name-only','FETCH_HEAD').lines.map(&:strip)
      abort unless paths.sort == [sha,second].sort.map { |id| "#{id}.json" }
      abort unless run('git','show',"FETCH_HEAD:#{sha}.json") == proof
      abort unless run('git','status','--porcelain').empty?
      FileUtils.mkdir_p('app/gems/.runtime')
      File.write('app/gems/.runtime/pending.lock', 'cache')
      run('git','add','-f','app/gems')
      run('git','commit','-m','accidental cache')
      sign(run('git','rev-parse','HEAD').strip,ok:false)
      run('git','rm','-r','app/gems')
      File.symlink('second','app/link')
      run('git','add','.')
      run('git','commit','-m','symlink')
      sign(run('git','rev-parse','HEAD').strip,ok:false)
    end
  end
end
puts 'PASS exact commit, key validation, updater verification, first publish, retries, history, gem cache and symlink rejection'
