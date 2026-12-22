# frozen_string_literal: true

require 'net/http'
require 'digest'
require 'fileutils'
require 'tmpdir'
require 'open3'

# All paths and hosts are fixed. No shell fragment, URL or archive name
# comes from the operator. New binaries stay outside the persistent volumes.
class RuntimePatch
  ROOT = '/opt/ysnp'
  PARTS = %w[ruby nginx].freeze
  attr_reader :step

  def self.prepared?(part) = File.symlink?("#{ROOT}/#{part}.next")
  def self.pending? = PARTS.any? { |part| prepared?(part) }
  def self.active? = PARTS.any? { |part| File.symlink?("#{ROOT}/#{part}") }

  def self.confirm
    return if @confirmed || ENV['YSNP_CONTAINER'] != '1'
    PARTS.each { |part| FileUtils.rm_f("#{ROOT}/#{part}.trial") }
    @confirmed = true
  end

  def self.activate_nginx
    system('sh', 'bin/activate-runtime', 'nginx', exception: true)
    ENV['PATH'] = ["#{ROOT}/nginx/bin", *ENV.fetch('PATH').split(':')].uniq.join(':')
    ENV['NGINX_HEADERS_MODULE'] = "#{ROOT}/nginx/ngx_http_headers_more_filter_module.so"
    @nginx_version = nil
  end

  def self.nginx_version
    @nginx_version ||= Open3.capture2e('nginx', '-v').first[%r{nginx/(\d+\.\d+\.\d+)}, 1]
  rescue SystemCallError
    nil
  end

  def initialize(component, version, checksum)
    raise ArgumentError, 'Choose Ruby or Nginx.' unless PARTS.include?(component)
    @component, @version, @checksum = component, version.to_s.strip, checksum.to_s.strip.downcase
    raise ArgumentError, 'Enter the official tar.gz SHA-256.' unless @checksum.match?(/\A[0-9a-f]{64}\z/)
    current = component == 'ruby' ? RUBY_VERSION : self.class.nginx_version
    raise ArgumentError, 'Unknown installed version.' unless current
    @series = current.split('.')[0,2].join('.')
    unless @version.match?(/\A#{Regexp.escape(@series)}\.[1-9]\d{0,4}\z/) && Gem::Version.new(@version) > Gem::Version.new(current)
      raise ArgumentError, "Choose a newer patch in the #{@series} series."
    end
    @step = 'preparation'
  end

  def label = "#{@component} #{@version}"

  def download(path)
    host, source = if @component == 'ruby'
                     ['cache.ruby-lang.org', "/pub/ruby/#{@series}/ruby-#{@version}.tar.gz"]
                   else
                     ['nginx.org', "/download/nginx-#{@version}.tar.gz"]
                   end
    @step = 'source download'
    http = Net::HTTP.new(host, 443, nil)
    http.use_ssl = true
    http.open_timeout = 10
    http.read_timeout = 45
    http.max_retries = 0
    http.request(Net::HTTP::Get.new(source)) do |response|
      raise IOError unless response.code == '200'
      File.open(path, 'wb') do |out|
        response.read_body do |chunk|
          raise IOError if out.pos + chunk.bytesize > 64 * 1024 * 1024
          out.write(chunk)
        end
      end
    end
    verify(path)
  end

  def verify(path)
    @step = 'checksum verification'
    raise IOError unless Digest::SHA256.file(path).hexdigest == @checksum
  end

  def build
    FileUtils.mkdir_p(ROOT, mode:0700)
    target = Dir.mktmpdir("#{@component}-#{@version}-", ROOT)
    Dir.mktmpdir('build-', ROOT) do |work|
      download("#{work}/source.tar.gz")
      @step = 'compilation or preflight'
      script = File.expand_path('../bin/build-patch', __dir__)
      env = {'PATH'=>'/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'HOME'=>work,
             'LANG'=>'C.UTF-8', 'TMPDIR'=>work, 'NGINX_HEADERS_MODULE'=>ENV['NGINX_HEADERS_MODULE']}
      system(env, '/bin/sh', script, @component, @version, target,
             chdir: work, unsetenv_others:true, close_others:true, exception:true)
    end
    @step = 'staging'
    File.symlink(target, "#{ROOT}/#{@component}.next")
    staged = true
  ensure
    FileUtils.remove_entry_secure(target) if target && !staged
  end
end
