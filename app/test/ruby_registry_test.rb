# frozen_string_literal: true

require 'minitest/autorun'
require 'fileutils'
require 'tmpdir'
require 'zlib'
require_relative '../lib/ruby_registry'

class RubyRegistryTest < Minitest::Test
  BUILD = 'RUN echo "$RUBY_DOWNLOAD_SHA256 *ruby.tar.xz" | sha256sum --check; make install;'
  CDN = 'https://production.cloudfront.docker.com/library/ruby/layer?signature=temporary'
  Response = Struct.new(:code, :headers, :body) do
    def [](name) = headers[name]
    def read_body
      offset = body.bytesize / 2
      yield body.byteslice(0, offset)
      yield body.byteslice(offset..)
    end
  end

  def setup
    @work = Dir.mktmpdir
    @series, _, patch = RUBY_VERSION.rpartition('.')
    @newer = "#{@series}.#{patch.to_i + 1}"
    @index = "#{RubyRegistry::REPOSITORY}/manifests/#{@series}-trixie"
    @archive = File.join(@work, 'ruby-layer-0.tar.gz')
  end

  def teardown = FileUtils.remove_entry(@work)
  def sha(data) = "sha256:#{Digest::SHA256.hexdigest(data)}"
  def descriptor(type, body) = {'mediaType'=>type, 'size'=>body.bytesize, 'digest'=>sha(body)}

  def serve(url, body)
    @responses[url] = Response.new('200', {'content-length'=>body.bytesize.to_s}, body)
  end

  # Synthetic OCI image with a large base, two Ruby layers and empty metadata
  # steps in between. The fake transport has no response for the base image.
  def image(arch: 'amd64', version: @newer, docker: false)
    @responses = {}
    @calls = []
    @registry = RubyRegistry.new
    calls = @calls
    responses = @responses
    @registry.define_singleton_method(:architecture) { arch }
    @registry.define_singleton_method(:request) do |uri, req, &block|
      calls << [uri.to_s, req]
      block.call(responses.fetch(uri.to_s))
    end
    type = docker ? 1 : 0
    serve(RubyRegistry::AUTH, JSON.generate('token'=>'pull-token'))
    @bodies = [Zlib.gzip("\0" * 1024), Zlib.gzip("\0" * 2048)]
    layers = [descriptor(RubyRegistry::LAYER[type], 'base').merge('size'=>450_000_000)]
    @blobs = @bodies.map do |body|
      layer = descriptor(RubyRegistry::LAYER[type], body)
      layers << layer
      url = "#{RubyRegistry::REPOSITORY}/blobs/#{layer['digest']}"
      serve(url, body)
      url
    end
    config = {
      'architecture'=>arch, 'os'=>'linux', 'config'=>{'Env'=>["RUBY_VERSION=#{version}"]},
      'rootfs'=>{'type'=>'layers', 'diff_ids'=>[sha('base'), *@bodies.map { |body| sha(Zlib.gunzip(body)) }]},
      'history'=>[{'created_by'=>'RUN apt-get install build-essential'},
                  {'created_by'=>'ENV RUBY_VERSION', 'empty_layer'=>true},
                  {'created_by'=>BUILD, 'empty_layer'=>false},
                  {'created_by'=>'ENV GEM_HOME', 'empty_layer'=>true},
                  {'created_by'=>'RUN mkdir -p "$GEM_HOME"'}]
    }
    yield config, layers if block_given?
    body = JSON.generate(config)
    @config = "#{RubyRegistry::REPOSITORY}/blobs/#{sha(body)}"
    serve(@config, body)
    body = JSON.generate('schemaVersion'=>2, 'mediaType'=>RubyRegistry::MANIFEST[type], 'layers'=>layers,
                         'config'=>descriptor(RubyRegistry::CONFIG[type], body))
    @manifest = "#{RubyRegistry::REPOSITORY}/manifests/#{sha(body)}"
    serve(@manifest, body)
    platform = {'architecture'=>arch, 'os'=>'linux'}
    platform['variant'] = 'v8' if arch == 'arm64'
    selected = descriptor(RubyRegistry::MANIFEST[type], body).merge('platform'=>platform)
    other = selected.merge('platform'=>{'os'=>'unknown','architecture'=>'unknown'})
    body = JSON.generate('schemaVersion'=>2, 'mediaType'=>RubyRegistry::INDEX[type], 'manifests'=>[other, selected])
    serve(@index, body)
    @responses[@index].headers['docker-content-digest'] = sha(body)
  end

  def rejected
    assert_raises(RubyRegistry::Invalid) { @registry.fetch(@work) { flunk 'Unverified archive was yielded' } }
    assert_empty Dir.children(@work)
  end

  def test_official_repository_and_verified_layer_order_for_both_platforms
    %w[amd64 arm64].each do |arch|
      image(arch: arch, docker: arch == 'amd64')
      @responses[CDN] = @responses[@blobs.last]
      @responses[@blobs.last] = Response.new('307', {'location'=>CDN}, '')
      received = []
      version = @registry.fetch(@work) do |path|
        assert_equal @work, File.dirname(path)
        assert_equal 0o600, File.stat(path).mode & 0o777
        received << File.binread(path)
      end
      assert_equal @newer, version
      assert_equal @bodies, received
      assert_empty Dir.children(@work)
      assert_equal [RubyRegistry::AUTH, @index, @manifest, @config, *@blobs, CDN], @calls.map(&:first)
      assert_nil @calls.first.last['Authorization']
      @calls[1...-1].each { |_, req| assert_equal 'Bearer pull-token', req['Authorization'] }
      assert_nil @calls.last.last['Authorization']
      assert_equal '/library/ruby/layer?signature=temporary', @calls.last.last.path
    end
  end

  def test_check_only_reads_metadata_and_skips_layer_download
    image
    assert_equal @newer, @registry.fetch(nil, check_only: true)
    assert_empty @calls.map(&:first) & @blobs
    assert_empty Dir.children(@work)
  end

  def test_current_older_and_incompatible_images_never_download_layers
    image(version: RUBY_VERSION)
    assert_raises(RubyRegistry::Current) { @registry.fetch(@work) }
    assert_equal @config, @calls.last.first
    ["#{@series}.0", '99.0.1', "#{@newer}-rc1"].uniq.each do |version|
      next if version == RUBY_VERSION
      image(version: version)
      rejected
      assert_equal @config, @calls.last.first
    end
    image { |config, _| config['architecture'] = 'arm64' }
    rejected
    image { |config, _| config['config']['Env'] << "RUBY_VERSION=#{@newer}" }
    rejected
  end

  def test_missing_ambiguous_misaligned_or_oversized_build_fails_before_download
    [
      ->(c, _) { c['history'][2]['created_by'] = 'RUN make install' },
      ->(c, _) { c['history'][0]['created_by'] = BUILD },
      ->(c, _) { c['history'].pop },
      ->(c, _) { c['rootfs']['diff_ids'].pop },
      ->(_, layers) { layers.last['size'] = RubyRegistry::DOWNLOAD_LIMIT },
      ->(_, layers) { layers.last['mediaType'] = 'application/octet-stream' },
      ->(_, layers) { layers.last['digest'] = '../other' }
    ].each do |change|
      image(&change)
      rejected
      assert_equal @config, @calls.last.first
    end
  end

  def test_digest_and_size_checks_at_each_step
    %i[index manifest config layer].each do |part|
      image
      url = {index: @index, manifest: @manifest, config: @config, layer: @blobs.first}.fetch(part)
      response = @responses.fetch(url)
      # Keep the JSON valid and the gzip header intact. Only the digest changes.
      offset = {index: response.body.index('unknown'), manifest: response.body.index('450000000'),
                config: response.body.index('build-essential'), layer: 4}.fetch(part)
      response.body.setbyte(offset, response.body.getbyte(offset) ^ 1)
      rejected
      response.body.setbyte(offset, response.body.getbyte(offset) ^ 1)
      response.headers['content-length'] = (response.body.bytesize + 1).to_s
      rejected
    end
    image
    @responses[@blobs.first].headers.clear
    @responses[@blobs.first].body << 'more'
    rejected
    image
    @responses[@index].headers.clear
    rejected
    image
    @responses[@config].headers['docker-content-digest'] = sha('conflicting')
    rejected
  end

  def test_invalid_or_ambiguous_platform_descriptor_stops_at_index
    [->(items) { items << items.last },
     ->(items) { items.last['platform']['os'] = 'windows' },
     ->(items) { items.last['size'] += 1 },
     ->(items) { items.last['size'] = RubyRegistry::METADATA_LIMIT + 1 },
     ->(items) { items.last['digest'] = '../other' }].each do |change|
      image
      index = JSON.parse(@responses[@index].body)
      change.call(index.fetch('manifests'))
      body = JSON.generate(index)
      serve(@index, body)
      @responses[@index].headers['docker-content-digest'] = sha(body)
      rejected
      refute_includes @calls.map(&:first), @config
    end
  end

  def test_token_limits_and_registry_errors_do_not_start_download
    image
    serve(RubyRegistry::AUTH, JSON.generate('token'=>"bad\nvalue"))
    rejected
    assert_equal 1, @calls.size
    image
    serve(RubyRegistry::AUTH, JSON.generate('token'=>'a' * 65_536))
    rejected
    assert_equal 1, @calls.size
    image
    @responses[@index].code = '429'
    rejected
    assert_equal @index, @calls.last.first
  end

  def test_redirects_are_limited_to_exact_https_cdn_hosts_for_blobs
    ['http://production.cloudfront.docker.com/file', 'https://production.cloudfront.docker.com.example.org/file',
     'https://production.cloudfront.docker.com:8443/file', 'https://user@production.cloudfront.docker.com/file',
     'https://other.r2.cloudflarestorage.com/file', '/relative'].each do |target|
      image
      @responses[@config] = Response.new('307', {'location'=>target}, '')
      rejected
      assert_equal @config, @calls.last.first
    end
    image
    @responses[@manifest] = Response.new('302', {'location'=>CDN}, '')
    rejected
    assert_equal @manifest, @calls.last.first
    image
    @responses[@config] = @responses[CDN] = Response.new('307', {'location'=>CDN}, '')
    rejected
    assert_equal 2, @calls.count { |url, _| url == CDN }
  end

  def test_cannot_overwrite_existing_file_or_leave_failed_extractions_behind
    image
    File.write(@archive, 'keep')
    assert_raises(RubyRegistry::Invalid) { @registry.fetch(@work) }
    assert_equal 'keep', File.read(@archive)
    File.unlink(@archive)
    assert_raises(RuntimeError) { @registry.fetch(@work) { raise 'extraction failed' } }
    assert_empty Dir.children(@work)
  end
end
