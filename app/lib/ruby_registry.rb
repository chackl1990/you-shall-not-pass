# frozen_string_literal: true

require 'digest/sha2'
require 'json'
require 'net/http'
require 'openssl'
require 'rbconfig'
require 'timeout'
require 'uri'

# Read only the official Ruby image for the running Linux platform. The tag
# is resolved once over HTTPS. Every subsequent object is addressed by digest.
class RubyRegistry
  class Current < StandardError; end
  class Invalid < StandardError; end

  AUTH = 'https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/ruby:pull'
  REGISTRY = 'registry-1.docker.io'
  REPOSITORY = "https://#{REGISTRY}/v2/library/ruby"
  CDN = %w[production.cloudfront.docker.com production.cloudflare.docker.com
           docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com].freeze
  INDEX = %w[application/vnd.oci.image.index.v1+json application/vnd.docker.distribution.manifest.list.v2+json].freeze
  MANIFEST = %w[application/vnd.oci.image.manifest.v1+json application/vnd.docker.distribution.manifest.v2+json].freeze
  CONFIG = %w[application/vnd.oci.image.config.v1+json application/vnd.docker.container.image.v1+json].freeze
  LAYER = %w[application/vnd.oci.image.layer.v1.tar+gzip application/vnd.docker.image.rootfs.diff.tar.gzip].freeze
  DIGEST = /\Asha256:[a-f0-9]{64}\z/
  METADATA_LIMIT = 2 * 1024 * 1024
  DOWNLOAD_LIMIT = 128 * 1024 * 1024

  def fetch(work, check_only: false)
    Timeout.timeout(180) do
      arch = architecture
      grant = document(AUTH, limit: 64 * 1024)
      @token = grant['token'] || grant['access_token']
      raise Invalid unless @token.is_a?(String) && @token.match?(/\A[A-Za-z0-9._~+\/-]+=*\z/)
      index = document("#{REPOSITORY}/manifests/#{series}-trixie", accept: INDEX)
      selected = select_manifest(index, arch)
      manifest = document("#{REPOSITORY}/manifests/#{selected['digest']}", descriptor: selected, accept: MANIFEST)
      raise Invalid unless manifest['schemaVersion'] == 2 && manifest['mediaType'] == selected['mediaType']
      config = validate(manifest['config'], CONFIG, METADATA_LIMIT)
      image = document("#{REPOSITORY}/blobs/#{config['digest']}", descriptor: config, blob: true)
      version = ruby_version(image, arch)
      layers = ruby_layers(image, manifest['layers'])
      next version if check_only
      layers.each_with_index do |layer, i|
        archive = File.join(work, "ruby-layer-#{i}.tar.gz")
        File.open(archive, 'wbx', 0o600) do |out|
          transfer("#{REPOSITORY}/blobs/#{layer['digest']}", out, limit: layer['size'], descriptor: layer, blob: true)
          out.close
          raise Invalid unless File.binread(archive, 3) == "\x1f\x8b\x08".b
          yield archive
        ensure
          File.unlink(archive) if File.exist?(archive)
        end
      end
      version
    end
  rescue KeyError, TypeError, JSON::ParserError, URI::Error, Timeout::Error, IOError,
         SocketError, SystemCallError, OpenSSL::SSL::SSLError, Net::HTTPBadResponse
    raise Invalid, 'Ruby image download or validation failed.', cause: nil
  ensure
    @token = nil
  end

  private

  def series = RUBY_VERSION.rpartition('.').first

  def architecture
    raise Invalid unless RbConfig::CONFIG['host_os'].start_with?('linux')
    case RbConfig::CONFIG['host_cpu']
    when 'x86_64', 'amd64' then 'amd64'
    when 'aarch64', 'arm64' then 'arm64'
    else raise Invalid
    end
  end

  def select_manifest(index, arch)
    entries = index['manifests']
    raise Invalid unless index['schemaVersion'] == 2 && INDEX.include?(index['mediaType']) && entries.is_a?(Array)
    found = entries.select do |item|
      validate(item, MANIFEST, METADATA_LIMIT)
      platform = item['platform']
      platform.is_a?(Hash) && platform['os'] == 'linux' && platform['architecture'] == arch &&
        (!platform['variant'] || (arch == 'arm64' && platform['variant'] == 'v8'))
    end
    raise Invalid unless found.size == 1
    found.first
  end

  def validate(item, types, limit)
    raise Invalid unless item.is_a?(Hash) && types.include?(item['mediaType']) &&
                         item['size'].is_a?(Integer) && item['size'].between?(1, limit) &&
                         item['digest'].is_a?(String) && DIGEST.match?(item['digest']) &&
                         !item.key?('urls') && !item.key?('data')
    item
  end

  def ruby_version(image, arch)
    raise Invalid unless image['architecture'] == arch && image['os'] == 'linux'
    env = image.dig('config', 'Env')
    raise Invalid unless env.is_a?(Array) && env.all?(String)
    versions = env.grep(/\ARUBY_VERSION=/)
    raise Invalid unless versions.one?
    version = versions.first.delete_prefix('RUBY_VERSION=')
    raise Current if version == RUBY_VERSION
    raise Invalid unless version.match?(/\A#{Regexp.escape(series)}\.[1-9]\d{0,4}\z/) &&
                         version.rpartition('.').last.to_i > RUBY_VERSION.rpartition('.').last.to_i
    version
  end

  # ENV and CMD produce history entries but no tar layer. Stop on a changed
  # build recipe instead of pulling buildpack-deps or guessing an offset.
  def ruby_layers(image, layers)
    history = image['history']
    ids = image.dig('rootfs', 'diff_ids')
    raise Invalid unless history.is_a?(Array) && layers.is_a?(Array) && layers.size.between?(1, 128) &&
                         image.dig('rootfs', 'type') == 'layers' && ids.is_a?(Array) && ids.size == layers.size &&
                         ids.all? { |id| id.is_a?(String) && DIGEST.match?(id) }
    layers.each { |item| validate(item, LAYER, 2**31) }
    steps = history.reject do |step|
      raise Invalid unless step.is_a?(Hash) && [true, false].include?(step.fetch('empty_layer', false))
      step['empty_layer']
    end
    raise Invalid unless steps.size == layers.size
    builds = steps.each_index.select do |i|
      command = steps[i]['created_by']
      command.is_a?(String) && command.include?('ruby.tar.xz') && command.include?('RUBY_DOWNLOAD_SHA256') &&
        command.match?(/\bmake\s+install\b/)
    end
    raise Invalid unless builds.one?
    selected = layers.drop(builds.first)
    raise Invalid if selected.sum { |item| item['size'] } > DOWNLOAD_LIMIT
    selected
  end

  def document(url, limit: METADATA_LIMIT, **options)
    body = +''.b
    transfer(url, body, limit: limit, **options)
    value = JSON.parse(body)
    raise Invalid unless value.is_a?(Hash)
    value
  end

  def request(uri, req, &block)
    http = Net::HTTP.new(uri.host, 443, nil)
    http.use_ssl = true
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    http.verify_hostname = true
    http.open_timeout = 10
    http.read_timeout = 25
    http.write_timeout = 10
    http.max_retries = 0
    http.request(req, &block)
  end

  def transfer(url, out, limit:, descriptor: nil, blob: false, accept: nil)
    uri = URI(url)
    limit = descriptor['size'] if descriptor
    3.times do
      req = Net::HTTP::Get.new(uri.request_uri, 'Accept-Encoding'=>'identity')
      req['Accept'] = accept.join(', ') if accept
      req['Authorization'] = "Bearer #{@token}" if uri.host == REGISTRY
      request(uri, req) do |response|
        if blob && %w[301 302 303 307 308].include?(response.code)
          uri = URI(response['location'].to_s)
          raise Invalid unless uri.is_a?(URI::HTTPS) && uri.port == 443 && CDN.include?(uri.host) &&
                               !uri.userinfo && !uri.fragment && !uri.path.empty?
          remaining = 8192
          response.read_body { |chunk| raise Invalid if (remaining -= chunk.bytesize).negative? }
          next
        end
        raise Invalid unless response.code == '200' && [nil, 'identity'].include?(response['content-encoding'])
        header = response['docker-content-digest']
        expected = descriptor&.fetch('digest') || header
        raise Invalid if header && header != expected
        raise Invalid if accept == INDEX && !DIGEST.match?(expected.to_s)
        length = response['content-length']
        raise Invalid if length && (!length.match?(/\A\d+\z/) || length.to_i > limit)
        digest = Digest::SHA256.new
        size = 0
        response.read_body do |chunk|
          size += chunk.bytesize
          raise Invalid if size > limit
          digest.update(chunk)
          out << chunk
        end
        raise Invalid if (length && size != length.to_i) || (descriptor && size != limit)
        raise Invalid if expected && "sha256:#{digest.hexdigest}" != expected
        return
      end
    end
    raise Invalid
  end
end
