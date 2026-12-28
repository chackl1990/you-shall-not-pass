# frozen_string_literal: true

require 'tmpdir'
require 'fileutils'
require_relative 'docker-release'

def check(value)
  raise 'Unexpected result' unless value
end

def reject
  yield
rescue RuntimeError, UpdateSignature::Invalid
  return
else
  raise 'Unexpectedly allowed release'
end

def release(tag, preview = false)
  {'tag_name'=>tag, 'draft'=>false, 'prerelease'=>preview}
end

check DockerRelease.tags('v0.0.1', true, []) == %w[0.0.1 prerelease]
check DockerRelease.tags('v1.2.3', false, [release('v2.0.0', true)]) == %w[1.2.3 1.2 1 latest]
check DockerRelease.tags('v1.2.3', true, [release('v1.2.10', true)]) == %w[1.2.3]
check DockerRelease.tags('v1.2.3', false, [release('v1.10.0')]) == %w[1.2.3 1.2]
check DockerRelease.tags('v1.2.3', false, [release('v1.2.4')]) == %w[1.2.3]
check DockerRelease.tags('v1.2.3', false, [release('v2.0.0')]) == %w[1.2.3 1.2 1]
%w[main v1 0.0.1 v1.2.3-rc1 v0.01.1 v1.2.3/foo].each { |tag| reject { DockerRelease.version(tag) } }

Dir.mktmpdir do |dir|
  sha = 'a' * 40
  key = OpenSSL::PKey.generate_key('ED25519')
  UpdateSignature.define_singleton_method(:key) { key }
  file = File.join(dir, '.ruby-version')
  File.write(file, '4.0')
  data = JSON.generate('commit'=>sha, 'repository'=>UpdateSignature::REPOSITORY,
                       'files'=>{'.ruby-version'=>Digest::SHA256.file(file).hexdigest})
  proof = {'manifest'=>[data].pack('m0'), 'signature'=>[key.sign(nil, data)].pack('m0')}
  run = {'id'=>12, 'head_sha'=>sha, 'head_branch'=>'main', 'event'=>'push', 'status'=>'completed',
         'conclusion'=>'success', 'head_repository'=>{'full_name'=>UpdateSignature::REPOSITORY},
         'path'=>'.github/workflows/rubytest.yml'}
  jobs = %w[rubytest sign].map do |name|
    {'name'=>name, 'run_id'=>12, 'head_sha'=>sha, 'conclusion'=>'success',
     'steps'=>[{'name'=>'Run Ruby tests', 'conclusion'=>'success'}]}
  end
  DockerRelease.verify(sha, run, jobs, proof, dir)
  %w[head_sha head_branch event status conclusion path].each do |field|
    reject { DockerRelease.verify(sha, run.merge(field=>'wrong'), jobs, proof, dir) }
  end
  reject { DockerRelease.verify(sha, run, jobs.take(1), proof, dir) }
  reject { DockerRelease.verify(sha, run, jobs.map { |job| job.merge('steps'=>[]) }, proof, dir) }
  reject { DockerRelease.verify(sha, run, jobs, proof.merge('signature'=>''), dir) }
  reject { DockerRelease.verify(sha, run, jobs, {'mode'=>'unsigned-main'}, dir) }
  File.write(file, 'tampered')
  reject { DockerRelease.verify(sha, run, jobs, proof, dir) }
end
puts 'PASS Docker Hub release tags, channel ordering, test gate and signature checks'
