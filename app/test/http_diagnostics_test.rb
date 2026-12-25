# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'

class HttpDiagnosticsTest < GateTest
  Response = Struct.new(:code, :body, :content_type) do
    def read_body
      yield body
    end
  end
  Client = Struct.new(:handler, :use_ssl, :verify_mode, :open_timeout, :read_timeout, :write_timeout, :max_retries) do
    def request(request)
      yield handler.call(request)
    end
  end
  DOMAIN = 'app.example.org'

  def setup
    super
    @previous = HttpDiagnostics.instance_variable_get(:@latest)
    HttpDiagnostics.instance_variable_set(:@latest, nil)
  end

  def teardown
    HttpDiagnostics.instance_variable_set(:@latest, @previous)
    super
  end

  def simulate(*responses)
    requests = []
    handler = lambda do |request|
      assert_equal 'application/json', request['Accept']
      assert_nil request['Cookie']
      assert_nil request['Authorization']
      requests << request.method
      if request.method == 'POST'
        assert_equal '/', request.path
        params = JSON.parse(request.body)
        assert_equal %w[domain method options], params.keys.sort
        assert_equal [DOMAIN, 'http-01'], params.values_at('domain','method')
        @token, @value = params.fetch('options').values_at('http_request_path','http_expect_response')
        assert_match(/\A[a-f0-9]{64}\z/, @token)
        assert_match(/\A[a-f0-9]{64}\z/, @value)
        refute_equal @token, @value
      else
        assert_equal "/#{DOMAIN}/42", request.path
      end
      assert_equal @value, HttpChallenge.lookup(DOMAIN, @token)
      response = responses.shift
      raise response if response.is_a?(Exception)
      return response if response.is_a?(Response)
      Response.new('200', JSON.generate(response), 'application/json')
    end
    client = Client.new(handler)
    factory = lambda do |*args|
      assert_equal ['letsdebug.net',443,nil], args
      client
    end
    result = Net::HTTP.stub(:new, factory) do
      HttpDiagnostics.stub(:sleep, nil) { HttpDiagnostics.run(DOMAIN, external:true) }
    end
    assert client.use_ssl
    assert_equal OpenSSL::SSL::VERIFY_PEER, client.verify_mode
    assert_equal 0, client.max_retries
    assert_nil HttpChallenge.lookup(DOMAIN, @token)
    refute_includes result.to_s, @value
    refute_includes result.to_s, @token
    assert_empty responses
    assert_equal ['POST'] + ['GET'] * (requests.size - 1), requests
    result
  end

  def submission = {'Domain'=>DOMAIN, 'ID'=>42}
  def report(status) = {'domain'=>DOMAIN, 'method'=>'http-01', 'id'=>42, 'status'=>status}

  def test_poll_only_an_explicit_test_and_keep_a_safe_summary
    complete = report('Complete').merge('result'=>{'problems'=>[
      {'severity'=>'Error', 'name'=>'UnexpectedHttpResponse', 'detail'=>'secret'},
      {'severity'=>'Warning', 'name'=>'<script>secret</script>'},
      {'severity'=>'Debug', 'name'=>'secret'}
    ]})
    data = simulate(submission, report('Queued'), report('Processing'), complete)
    assert_equal 'failed', data[:outcome]
    assert_match(/reported errors/, data[:message])
    assert_equal "https://letsdebug.net/#{DOMAIN}/42", data[:url]
    assert_equal ['Error · UnexpectedHttpResponse', 'Warning · See report'], data[:findings]
    refute_includes data.to_s, 'secret'
    assert_equal data, HttpDiagnostics.latest
    Time.stub(:now, Time.at(data[:at] + 901)) { assert_nil HttpDiagnostics.latest }
  end

  def test_outcomes_distinguish_warnings_unconfirmed_and_mismatched_local_proof
    warning = simulate(submission, report('Complete').merge('result'=>{'ok'=>false, 'problems'=>[
      {'severity'=>'Warning', 'name'=>'UnusualDns'}
    ]}))
    assert_equal 'warning', warning[:outcome]
    assert_equal 'failed', simulate(submission, report('Complete').merge('result'=>{'ok'=>false}))[:outcome]
    HttpDiagnostics.stub(:local, {DOMAIN=>'ok'}) do
      assert_equal 'passed', HttpDiagnostics.run(DOMAIN, external:false)[:outcome]
    end
    HttpDiagnostics.stub(:local, {DOMAIN=>'404'}) do
      assert_equal 'failed', HttpDiagnostics.run(DOMAIN, external:false)[:outcome]
    end
  end

  def test_transport_failures_and_untrusted_reports_clear_proof
    [Response.new('302', '', 'text/html'), Response.new('200', '{', 'application/json'),
     Response.new('200', 'a' * (HttpDiagnostics::LIMIT + 1), 'application/json'),
     submission.merge('Domain'=>'other.example.org'), submission.merge('ID'=>'../oops')].each do |bad|
      assert_match(/verify/, simulate(bad)[:message])
    end
    assert_match(/rate limit/, simulate(Response.new('429', 'private', 'text/plain'))[:message])
    assert_match(/timed out/, simulate(submission, Timeout::Error.new)[:message])
    assert_match(/cancelled/, simulate(submission, report('Cancelled'))[:message])
    assert_match(/verify/, simulate(submission, report('Complete').merge('id'=>43))[:message])
    assert_match(/verify/, simulate(submission, report('Complete').merge('result'=>[]))[:message])
    success = simulate(submission, report('Complete').merge('result'=>{'ok'=>true}))
    assert_equal 'passed', success[:outcome]
    assert_empty success[:findings]
    assert_match(/no errors or warnings/, success[:message])
    HttpDiagnostics::EXTERNAL.synchronize { assert_nil HttpDiagnostics.run(DOMAIN, external:true) }
  end
end
