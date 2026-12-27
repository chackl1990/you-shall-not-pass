# frozen_string_literal: true

require 'net/http'
require 'timeout'
require 'time'
require_relative 'update_files'

class GithubUpdates
  class Unavailable < StandardError; end
  REPO = 'chackl1990/you-shall-not-pass'
  TAG = /\A[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\z/
  def request(http, path, limit)
    req = Net::HTTP::Get.new(path)
    req['User-Agent'] = 'YouShallNotPass-Update'
    req['Accept'] = 'application/vnd.github+json' if http.address == 'api.github.com'
    body = ''.b
    http.request(req) do |response|
      case response.code
      when '200' then nil
      when '404' then raise Unavailable, 'No matching published release or application files found.'
      when '403','429' then raise Unavailable, 'GitHub limited or denied access. Try again later.'
      else raise Unavailable, "GitHub returned HTTP #{response.code}."
      end
      response.read_body do |part|
        raise UpdateFiles::Invalid if body.bytesize + part.bytesize > limit
        body << part
      end
    end
    body
  end

  def connect(host, &block)
    http = Net::HTTP.new(host, 443, nil)
    http.use_ssl = true
    http.open_timeout = 5
    http.read_timeout = 12
    http.start(&block)
  end

  def api(path)
    connect('api.github.com') do |http|
      JSON.parse(request(http, "/repos/#{REPO}/#{path}", 8 * 1024 * 1024))
    end
  end

  def tested?(sha)
    runs = api("actions/workflows/rubytest.yml/runs?branch=main&event=push&head_sha=#{sha}&per_page=1")
    run = runs.fetch('workflow_runs').first
    return false unless run && run['head_sha'] == sha && run['head_branch'] == 'main' &&
                        run['event'] == 'push' && run['path'] == '.github/workflows/rubytest.yml' &&
                        run['status'] == 'completed' && run['conclusion'] == 'success' &&
                        run.dig('head_repository','full_name') == REPO && run['id'].is_a?(Integer)

    api("actions/runs/#{run['id']}/jobs?filter=latest").fetch('jobs').any? do |job|
      job['name'] == 'rubytest' && job['head_sha'] == sha && job['conclusion'] == 'success' &&
        job.fetch('steps', []).any? { |step| step['name'] == 'Run Ruby tests' && step['conclusion'] == 'success' }
    end
  end

  def release(source, tag)
    row = case source
          when 'latest' then api('releases/latest')
          when 'custom' then api("releases/tags/#{URI.encode_www_form_component(tag)}")
          when 'preview'
            api('releases?per_page=100').select { |r| r['prerelease'] && !r['draft'] }
              .max_by { |r| Time.iso8601(r.fetch('published_at')) }
          end
    raise Unavailable, 'No matching published release found.' unless row && !row['draft'] &&
      (source != 'latest' || !row['prerelease']) && (source != 'custom' || tag == row['tag_name'])
    raise UpdateFiles::Invalid unless TAG.match?(row['tag_name'].to_s)
    row['tag_name']
  end

  def reference(source, tag)
    main = source == 'main'
    label = main ? 'main' : release(source, tag)
    ref = main ? 'heads/main' : "tags/#{URI.encode_www_form_component(label)}"
    object = api("git/ref/#{ref}").fetch('object')
    4.times do
      break unless object['type'] == 'tag' && UpdateFiles::SHA.match?(object['sha'].to_s)
      object = api("git/tags/#{object['sha']}").fetch('object')
    end
    sha = object['sha']
    raise UpdateFiles::Invalid unless object['type'] == 'commit' && UpdateFiles::SHA.match?(sha.to_s)
    [label, sha]
  end

  def resolve(source, tag)
    label, sha = reference(source, tag)
    tree = tested_tree(sha)
    signature(sha, UpdateFiles.new.manifest(tree), main: source == 'main')
    [label, sha, tree]
  end

  def tested_tree(sha)
    raise UpdateFiles::Invalid unless UpdateFiles::SHA.match?(sha)
    unless tested?(sha)
      raise Unavailable, "A successful rubytest run on main is required for #{sha[0,12]}."
    end
    tree = api("git/commits/#{sha}").dig('tree','sha')
    raise UpdateFiles::Invalid unless UpdateFiles::SHA.match?(tree.to_s)
    root = api("git/trees/#{tree}")
    app = root.fetch('tree').find { |f| f['path'] == 'app' && f['type'] == 'tree' }
    raise Unavailable, 'This revision has no compatible app directory.' unless app && UpdateFiles::SHA.match?(app['sha'].to_s)
    api("git/trees/#{app['sha']}?recursive=1")
  end

  def signature(sha, manifest, main: false)
    if main && UpdateSignature.unsigned_main?
      return {'mode'=>'unsigned-main'}
    end
    # Signatures live on a separate branch, keyed by immutable commit ID.
    # The branch is untrusted storage; only the offline key authenticates it.
    proof = connect('raw.githubusercontent.com') do |http|
      JSON.parse(request(http, "/#{REPO}/update-signatures/#{sha}.json", UpdateSignature::MAX_PROOF * 2))
    end
    UpdateSignature.verify(proof, sha, manifest.keys)
    proof
  rescue UpdateSignature::Invalid, JSON::ParserError, Unavailable
    raise Unavailable, 'Missing or invalid independent application signature. Check the trusted public key and signed commit.'
  end

  def download(files, sha, manifest, main: false)
    proof = signature(sha, manifest, main: main)
    connect('raw.githubusercontent.com') do |http|
      files.stage(sha, manifest, proof: proof) { |path| request(http, "/#{REPO}/#{sha}/app/#{path}", UpdateFiles::MAX) }
    end
  end
end

module Updates
  extend self
  SOURCES = {'latest'=>'Latest Release', 'preview'=>'Latest Pre-Release',
             'custom'=>'Custom Release', 'main'=>'Current main commit with passing Ruby tests'}.freeze
  DEFAULT_HOURS = 6
  HOURS = 1..168
  RESCHEDULE = SizedQueue.new(1)
  LOCK = Mutex.new

  def state
    Store.all('updates').first || {'source'=>'latest'}
  end

  def interval_hours(row = state)
    hours = row['interval_hours']
    hours.is_a?(Integer) && HOURS.cover?(hours) ? hours : DEFAULT_HOURS
  end

  # Wake only to recalculate the timeout when the administrator changes it.
  def wait_for_check
    loop do
      return unless RESCHEDULE.pop(timeout: interval_hours * 3600)
    end
  end

  def running
    checked = state
    return checked['sha'] if checked['sha'] && !checked['available']
    installed = UpdateFiles.new.installed['sha']
    return installed if installed
    return 'Local checkout' unless File.file?(File.join(__dir__, 'portal_templates.rb'))
    ENV['GATE_REVISION'] || 'Local build'
  end

  # Files are activated before Ruby starts. A completed check can identify
  # the release tag for a running revision without another network request.
  def sidebar_version
    @sidebar_version ||= begin
      installed = UpdateFiles.new.installed
      installed = {} unless installed.is_a?(Hash)
      checked = state
      sha = installed['sha'] || (checked['sha'] if checked['available'] == false)
      tag = installed['tag']
      tag ||= checked['label'] if sha && checked['sha'] == sha && checked['source'] != 'main'
      version = tag || sha
      # An /app bind mount hides the image's compiled templates and can
      # contain a completely different revision than the Docker build.
      version = ENV['GATE_REVISION'] if !version && File.file?(File.join(__dir__, 'portal_templates.rb'))
      version = version.to_s
      if UpdateFiles::SHA.match?(version)
        version[0,12]
      elsif GithubUpdates::TAG.match?(version) && version != 'unknown'
        version
      else
        'development'
      end
    rescue JSON::ParserError, SystemCallError
      'development'
    end
  end

  def busy? = LOCK.synchronize { !!@busy }

  def reserve
    LOCK.synchronize do
      return false if @busy
      @busy = true
    end
  end

  def release
    LOCK.synchronize { @busy = false }
  end

  def submit(params, user)
    raise Management::Forbidden unless user['admin']
    action = params['action']
    raise ArgumentError, 'Invalid action.' unless %w[check stage].include?(action)
    if action == 'stage' && defined?(RuntimePatch) && RuntimePatch.pending?
      raise ArgumentError, 'Activate the pending runtime patch before staging application changes.'
    end
    raise ArgumentError, 'An update task is already running.' unless reserve
    begin
      raise ArgumentError, 'Restart Ruby to activate the pending update.' if UpdateFiles.new.pending
      row = state
      if action == 'check'
        source = params['source']
        tag = source == 'custom' ? params['tag'].to_s.strip : ''
        raise ArgumentError, 'Choose an update source.' unless SOURCES.key?(source)
        raise ArgumentError, 'Enter a release tag such as v1.2.3.' if source == 'custom' && !GithubUpdates::TAG.match?(tag)
        previous = interval_hours(row)
        hours = Integer(params.fetch('interval_hours', previous).to_s, 10, exception: false)
        raise ArgumentError, "Choose a check interval of #{HOURS.min} to #{HOURS.max} whole hours." unless hours && HOURS.cover?(hours)
        row = Store.save('updates', {'id'=>row['id'], 'source'=>source, 'tag'=>tag, 'interval_hours'=>hours})
        RESCHEDULE.push(true) if hours != previous && RESCHEDULE.empty?
      else
        raise ArgumentError, 'Check for updates again.' unless row['available'] && row['sha'] == params['sha']
      end
      Management.audit(user, action == 'stage' ? "Requested app update #{row['sha']}" : "Checked #{row['source']} updates", 'admin')
      task = Thread.new do
        action == 'stage' ? perform(row, stage: true) : check_sources(row)
      ensure
        release
      end
    ensure
      release unless task
    end
  end

  def automatic
    return unless reserve
    begin
      check_sources(UpdateFiles.new.pending ? nil : state)
    ensure
      release
    end
  end

  # The caller already owns the update lock. No staging, restart or gem
  # installation is part of the scheduled version checks.
  def check_sources(row)
    perform(row) if row
  ensure
    Maintenance.check_runtimes if defined?(Maintenance) && Maintenance.enabled?
  end
  private :check_sources

  def perform(row, stage: false, github: GithubUpdates.new, files: UpdateFiles.new)
    next_row = row.merge('checked'=>Time.now.to_i, 'error'=>nil, 'sha'=>nil, 'label'=>nil, 'available'=>false)
    begin
      if stage && defined?(Supervisor) && Supervisor.connected?
        # Resolve the selected release again here. Only its immutable SHA
        # crosses the boundary. The worker verifies CI and the tree itself.
        label, sha = Timeout.timeout(60) { github.reference(row['source'], row['tag']) }
        raise GithubUpdates::Unavailable, 'The target changed. Check again before installing.' unless sha == row['sha']
        begin
          status = Supervisor.request("app-stage #{sha} #{row['source'] == 'main' ? 'main' : 'release'}") { |on| Isolation.report(:updater, on) }
          raise UpdateFiles::Invalid if status == 'unsafe'
          raise IOError unless status == 'ok'
        ensure
          Isolation.report(:updater, nil)
        end
        next_row.merge!('label'=>label, 'sha'=>sha, 'available'=>true)
      else
        Timeout.timeout(stage ? 300 : 60) do
          label, sha, tree = github.resolve(row['source'], row['tag'])
          raise GithubUpdates::Unavailable, 'The target changed. Check again before installing.' if stage && sha != row['sha']
          manifest = files.manifest(tree)
          available = !files.current?(manifest)
          github.download(files, sha, manifest, main: row['source'] == 'main') if stage && available
          next_row.merge!('label'=>label, 'sha'=>sha, 'available'=>available)
        end
      end
    rescue GithubUpdates::Unavailable => e
      next_row['error'] = e.message
    rescue UpdateFiles::Invalid
      next_row['error'] = 'Incompatible application, unsafe path, Ruby version mismatch or failed integrity check.'
    rescue Errno::EROFS, Errno::EACCES, Errno::ENOSPC
      next_row['error'] = 'Check write access and available space under /app.'
    rescue StandardError => e
      warn "Update check failed (#{e.class})"
      next_row['error'] = 'Could not verify the update. Check GitHub access and try again.'
    end
    Store.save('updates', next_row).tap { @sidebar_version = nil }
  end
end
