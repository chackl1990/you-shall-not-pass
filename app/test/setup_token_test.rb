# frozen_string_literal: true

require 'open3'
require 'rack/mock'
require_relative 'helper'
require_relative 'login_form_client'
require_relative '../lib/app'

class SetupTokenTest < GateTest
  include LoginFormClient

  CLI = File.expand_path('../bin/setup-token', __dir__)

  def setup
    super
    @tokens = Identity.setup_tokens
    @zone = ENV['TZ']
    @app = Rack::MockRequest.new(Class.new(App) do
      def login_delay = nil
    end.new)
  end

  def teardown
    ENV['TZ'] = @zone
    @tokens.stop
    super
  end

  def test_issue_only_on_command_and_replace_immediately
    refute @tokens.valid?('')
    output, _, status = Open3.capture3({'DATA'=>@tmp}, RbConfig.ruby, CLI)
    refute status.success?
    assert_empty output
    begin
      @tokens.start
      assert_equal 0o600, File.stat(SetupToken.path(@tmp)).mode & 0o777
    rescue Errno::EPERM
      raise if ENV['YSNP_CONTAINER']
      @paired = true
    end
    first = command(CLI)
    assert @tokens.valid?(first)
    second = command(File.expand_path('../bin/ysnp', __dir__), 'setup-token')
    refute @tokens.valid?(first)
    assert @tokens.valid?(second)
    refute @tokens.consume(first) { flunk 'Replaced token reached setup' }
    Dir.glob("#{@tmp}/**/*").select { |path| File.file?(path) }.each do |path|
      bytes = File.binread(path)
      refute bytes.include?(second) || bytes.include?(Identity.digest(second))
    end
    Identity.setup
    refute Identity.setup_tokens.valid?(second)
  end

  def test_expiration_is_measured_from_issue_and_never_renews
    time = 10_000.0
    @tokens.stub(:now, -> { time }) do
      token = issue
      time += 599.99
      assert @tokens.valid?(token)
      time += 0.01
      SecureRandom.stub(:urlsafe_base64, ->(*) { flunk 'Unexpected token generation' }) do
        refute @tokens.consume(token) { flunk 'Expired token reached setup' }
        refute @tokens.valid?(token)
        assert_includes setup_page.body, '10 minutes'
      end
      assert @tokens.valid?(issue)
    end
  end

  def test_invalid_requests_never_issue_or_invalidate_a_token
    token = issue
    assert_nil issue("GET /\n")
    assert_nil issue("issue\nx")
    assert @tokens.valid?(token)
    body = setup_page.body
    refute body.include?(token)
    refute_match(/docker compose|setup\.sock|bin\/(?:setup-token|ysnp)/i, body)
    assert_includes setup_page(setup_submission('wrong')).body, 'Access denied.'
    assert_empty Store.all('users')
    assert @tokens.valid?(token)
  end

  def test_initial_submission_requires_matching_issued_form
    active = issue
    payload = setup_submission(active)
    assert_equal 403, setup_page(payload.except('_form')).status
    assert_equal 403, setup_page(payload.merge('_form'=>'f'*104)).status
    assert_equal 403, setup_page(payload.merge('token'=>active)).status
    assert_equal 403, setup_page(payload.merge('_sealed'=>'{"key":{"extra":"field"}}')).status
    assert_empty Store.all('users')
    assert @tokens.valid?(active)
    assert_equal 303, setup_page(payload).status
    refute @tokens.valid?(active)
    assert_equal 1, Store.all('users').size
  end

  def test_rotation_during_password_hashing_and_single_success
    token = issue
    latest = nil
    Identity.stub(:password_hash, ->(_) { latest = issue; 'unused' }) do
      assert_includes setup_page(setup_submission(token)).body, 'Access denied.'
    end
    assert_empty Store.all('users')
    submission = setup_submission(latest)
    response = setup_page(submission)
    assert_equal 303, response.status
    assert_equal '/', response['location']
    assert_equal [true], Store.all('users').map { |user| user['admin'] }
    refute @tokens.valid?(latest)
    refute @tokens.consume(latest) { flunk 'Consumed twice' }
    assert_nil issue
    refute @tokens.start
    assert_equal '/login', setup_page(submission)['location']
  end

  private

  def command(*args)
    if @paired
      result = UNIXSocket.pair do |client, server|
        worker = Thread.new { @tokens.send(:serve, server) }
        env = {'RUBYOPT'=>[ENV['RUBYOPT'], "-r#{__dir__}/setup_pair"].compact.join(' ')}
        text = IO.popen(env, [RbConfig.ruby, *args], in:client, err:[:child, :out], &:read)
        worker.value
        text
      end
      status = $?
    else
      result, status = Open3.capture2e({'DATA'=>@tmp}, RbConfig.ruby, *args)
    end
    assert status.success?
    assert result.include?('10 minutes')
    token = result.lines.last.chomp
    assert token.match?(/\A[A-Za-z0-9_-]{43}\z/)
    token
  end

  def issue(request = SetupToken::REQUEST)
    UNIXSocket.pair do |client, server|
      client.write(request)
      client.close_write
      @tokens.send(:serve, server)
      client.gets&.chomp
    end
  end

  def setup_page(params = nil, path: '/_gate/setup')
    @app.request(params ? 'POST' : 'GET', "https://portal.test#{path}",
                 'HTTP_X_GATE_SCOPE'=>'admin', 'HTTP_X_GATE_IP'=>'192.0.2.10',
                 'HTTP_COOKIE'=>"__Host-csrf=#{'a' * 64}", params: params || {})
  end

  def setup_submission(token)
    form = {'_csrf'=>'a' * 64, '_form'=>login_form_token(setup_page)}
    response = setup_page(form.merge('operation'=>'/_gate/setup'), path: '/_gate/challenge')
    assert_equal 200, response.status
    fields = {'token'=>token, 'password'=>'test-password', 'confirm'=>'test-password'}
    envelope = seal_form_fields(JSON.parse(response.body), fields)
    form.merge('_sealed'=>JSON.generate(envelope), 'username'=>'owner', 'timezone'=>'UTC')
  end
end
