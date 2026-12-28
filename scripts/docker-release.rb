# frozen_string_literal: true

require_relative '../app/lib/update_signature'

module DockerRelease
  extend self
  TAG = /\Av(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z/

  def version(tag)
    raise 'Expected vX.Y.Z' unless tag.bytesize <= 128 && (match = TAG.match(tag))
    match.captures.map(&:to_i)
  end

  def verify(sha, run, jobs, proof, root = 'app')
    raise 'Expected successful main push' unless
      sha.match?(/\A[0-9a-f]{40}\z/) && run.fetch('head_sha') == sha &&
      run.fetch('head_branch') == 'main' && run.fetch('event') == 'push' &&
      run.dig('head_repository', 'full_name') == UpdateSignature::REPOSITORY &&
      run.fetch('path') == '.github/workflows/rubytest.yml' &&
      run.fetch('status') == 'completed' && run.fetch('conclusion') == 'success'
    %w[rubytest sign].each do |name|
      job = jobs.find { |j| j['name'] == name && j['run_id'] == run.fetch('id') && j['head_sha'] == sha }
      raise "Missing successful #{name} job" unless job && job['conclusion'] == 'success'
      next unless name == 'rubytest'
      raise 'Missing Ruby test step' unless job.fetch('steps').any? do |step|
        step['name'] == 'Run Ruby tests' && step['conclusion'] == 'success'
      end
    end

    paths = Dir.glob('**/*', File::FNM_DOTMATCH, base: root).reject do |path|
      file = File.join(root, path)
      raise 'Unexpected application symlink' if File.symlink?(file)
      File.directory?(file)
    end
    raise 'Empty application' if paths.empty?
    hashes = UpdateSignature.verify(proof, sha, paths)
    raise 'Unsigned application' unless hashes
    hashes.each do |path, hash|
      raise 'Application file mismatch' unless Digest::SHA256.file(File.join(root, path)).hexdigest == hash
    end
  end

  # Re-running an older release must not roll a newer channel back.
  def tags(tag, preview, releases)
    numbers = version(tag)
    result = [numbers.join('.')]
    newer = releases.filter_map do |release|
      next if release.fetch('draft') || release.fetch('prerelease') != preview
      other = release.fetch('tag_name')
      next unless TAG.match?(other)
      v = version(other)
      v if (v <=> numbers).positive?
    end
    if preview
      result << 'prerelease' if newer.empty?
    else
      [2, 1].each do |length|
        prefix = numbers.first(length)
        result << prefix.join('.') unless newer.any? { |v| v.first(length) == prefix }
      end
      result << 'latest' if newer.empty?
    end
    result
  end
end

if $PROGRAM_NAME == __FILE__
  sha = ENV.fetch('GITHUB_SHA')
  tag = ENV.fetch('GITHUB_REF_NAME')
  event = JSON.parse(File.read(ENV.fetch('GITHUB_EVENT_PATH'))).fetch('release')
  raise 'Unexpected release' unless event.fetch('tag_name') == tag && !event.fetch('draft') &&
                                    ENV.fetch('GITHUB_REF') == "refs/tags/#{tag}"
  case ARGV.fetch(0)
  when 'verify'
    DockerRelease.version(tag)
    run, jobs, proof = ARGV.drop(1).map { |file| JSON.parse(File.read(file)) }
    key = OpenSSL::PKey.read(File.binread('dockerbuild/update-signing.pub'))
    raise 'Expected public Ed25519 key' unless key.oid == 'ED25519'
    UpdateSignature.define_singleton_method(:key) { key }
    DockerRelease.verify(sha, run, jobs.fetch('jobs'), proof)
  when 'tags'
    releases = JSON.parse($stdin.read).flatten
    current = releases.find { |r| r['id'] == event.fetch('id') }
    raise 'Release changed or withdrawn' unless current && !current.fetch('draft') &&
      current.fetch('tag_name') == tag && current.fetch('prerelease') == event.fetch('prerelease')
    puts DockerRelease.tags(tag, event.fetch('prerelease'), releases)
  else
    abort 'Expected verify or tags'
  end
end
