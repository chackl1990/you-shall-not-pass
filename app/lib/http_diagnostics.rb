# frozen_string_literal: true

require 'json'
require 'net/http'
require 'openssl'
require 'securerandom'
require 'timeout'
require_relative 'http_challenge'
require_relative 'certificate_activity'

# No scheduler or long-lived client. Only an authenticated POST starts a test.
module HttpDiagnostics
  extend self
  HOST = 'letsdebug.net'
  LIMIT = 256 * 1024
  WAIT = 40
  LOCAL = Mutex.new
  EXTERNAL = Mutex.new
  class InvalidReport < StandardError; end
  class RateLimited < StandardError; end

  def latest
    report = @latest
    report if report && Time.now.to_i - report[:at] < 900
  end

  # Shared with the local-only compatibility API. Keep Puma slots free for callbacks.
  def local(domains)
    return unless LOCAL.try_lock
    begin
      CertificateActivity.work do
        http = Net::HTTP.new('127.0.0.1', Proxy.http_port, nil)
        http.open_timeout = http.read_timeout = 2
        domains.to_h do |name|
          token = SecureRandom.hex(32)
          nonce = SecureRandom.hex(32)
          response = HttpChallenge.with_token(name, token, nonce) do
            http.get(HttpChallenge::PREFIX + token, 'Host'=>name)
          end
          status = response.code == '200' ? (response.body == nonce ? 'ok' : 'other:Invalid response') : response.code
          [name, status]
        end
      end
    ensure
      LOCAL.unlock
    end
  end

  def run(domain, external:)
    if external
      return unless EXTERNAL.try_lock
      begin
        result = CertificateActivity.work { external_test(domain) }
        return unless result
      ensure
        EXTERNAL.unlock
      end
    else
      checks = local([domain])
      return unless checks
      result = checks[domain] == 'ok' ? {outcome:'passed', message:'Local proof matched.'} : {outcome:'failed', message:'Local proof did not match.'}
    end
    @latest = result.merge(domain:domain, external:external, at:Time.now.to_i).freeze
  rescue SystemCallError, IOError, Timeout::Error, SocketError
    @latest = {domain:domain, external:external, at:Time.now.to_i, outcome:'failed', message:'Connection failed or timed out.'}.freeze
  end

  private

  def external_test(domain)
    token = SecureRandom.hex(32)
    value = SecureRandom.hex(32)
    HttpChallenge.with_token(domain, token, value) do
      Timeout.timeout(WAIT) do
        request = Net::HTTP::Post.new('/')
        request['Content-Type'] = 'application/json'
        request.body = JSON.generate(domain:domain, method:'http-01',
                                     options:{http_request_path:token, http_expect_response:value})
        submission = exchange(request)
        id = submission['ID']
        raise InvalidReport unless submission['Domain'] == domain && id.is_a?(Integer) && id.between?(1, 2**64 - 1)
        path = "/#{domain}/#{id}"
        loop do
          sleep 3
          report = exchange(Net::HTTP::Get.new(path))
          raise InvalidReport unless report.values_at('id', 'domain', 'method') == [id, domain, 'http-01']
          case report['status']
          when 'Queued', 'Processing' then next
          when 'Cancelled' then return {outcome:'failed', message:'Let’s Debug cancelled this test.'}
          when 'Complete' then return summary(report['result']).merge(url:"https://#{HOST}#{path}")
          else raise InvalidReport
          end
        end
      end
    end
  rescue RateLimited
    {outcome:'failed', message:'Let’s Debug rate limit reached. Try again later.'}
  rescue InvalidReport, JSON::ParserError, Net::ProtocolError, Net::HTTPBadResponse, OpenSSL::SSL::SSLError
    {outcome:'failed', message:'Could not verify the Let’s Debug response.'}
  end

  # Do not expose remote error bodies, traces, echoed proofs or arbitrary URLs.
  def summary(result)
    raise InvalidReport unless result.is_a?(Hash)
    return {outcome:'failed', message:'Let’s Debug could not finish the checks.'} unless result['error'].to_s.empty?
    problems = result.fetch('problems', [])
    raise InvalidReport unless problems.is_a?(Array)
    findings = problems.filter_map do |problem|
      raise InvalidReport unless problem.is_a?(Hash)
      level, name = problem.values_at('severity', 'name')
      next if level == 'Debug'
      raise InvalidReport unless %w[Info Warning Error Fatal].include?(level) && name.is_a?(String)
      name = 'See report' unless name.match?(/\A[A-Za-z][A-Za-z0-9_]{0,59}\z/)
      "#{level} · #{name}"
    end
    outcome, message = if findings.any? { |item| item.start_with?('Error ', 'Fatal ') }
                         ['failed', 'Let’s Debug reported errors. Check the public report before requesting a certificate.']
                       elsif findings.any? { |item| item.start_with?('Warning ') }
                         ['warning', 'Let’s Debug reported warnings.']
                       elsif result['ok'] == true
                         ['passed', 'Let’s Debug reported no errors or warnings.']
                       else
                         ['failed', 'Let’s Debug could not confirm a successful test.']
                       end
    {outcome:outcome, message:message, findings:findings.uniq.first(12)}
  end

  def exchange(request)
    request['Accept'] = 'application/json'
    request['Accept-Encoding'] = 'identity'
    http = Net::HTTP.new(HOST, 443, nil)
    http.use_ssl = true
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    http.open_timeout = http.read_timeout = http.write_timeout = 5
    http.max_retries = 0
    body = +''.b
    http.request(request) do |response|
      raise RateLimited if response.code == '429'
      raise InvalidReport unless response.code == '200' && response.content_type == 'application/json'
      response.read_body do |part|
        raise InvalidReport if body.bytesize + part.bytesize > LIMIT
        body << part
      end
    end
    data = JSON.parse(body, max_nesting: 12)
    raise InvalidReport unless data.is_a?(Hash)
    data
  end
end
