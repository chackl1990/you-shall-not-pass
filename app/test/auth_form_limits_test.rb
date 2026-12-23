# frozen_string_literal: true

require 'minitest/autorun'
require_relative '../lib/auth_form'

class AuthFormLimitsTest < Minitest::Test
  def encoded(size)
    ['a' * size].pack('m0')
  end

  def envelope
    {'id'=>'a' * 64, 'key'=>encoded(44), 'iv'=>encoded(12), 'data'=>encoded(64)}
  end

  def test_invalid_inputs_are_rejected_before_parsing
    JSON.stub(:parse, ->(*) { flunk 'Rejected input reached JSON.parse' }) do
      [nil, {}, '[]', "{\"password\":\"\xff\"}".b, '{' * AuthForm::CIPHERTEXT_LIMIT].each do |raw|
        assert_raises(AuthForm::Invalid) { AuthForm.object(raw) }
      end
      assert_raises(AuthForm::Invalid) { AuthForm.envelope('{' * (AuthForm::ENVELOPE_LIMIT + 1)) }
    end
  end

  def test_sealed_json_is_one_object_with_unique_flat_string_fields
    fields = {'password'=>'Pünktchen ✓', 'confirm'=>'Pünktchen ✓'}
    assert_equal fields, AuthForm.object(JSON.generate(fields).b)
    ['{}', '{/* comment */"code":"123456"}', '{"password":"bad\q"}',
     '{"password":{"text":"a"}}', '{"password":[]}', '{"password":false}',
     '{"password":null}', '{"code":"a","\\u0063ode":"b"}', '{"password[]":"a"}',
     '{"a":"a","b":"b","c":"c","d":"d","e":"e"}', '{"password":"a"}{}'].each do |raw|
      assert_raises(AuthForm::Invalid) { AuthForm.object(raw) }
    end
  end

  def test_envelope_requires_exact_names_and_strict_encoding
    sample = envelope
    assert_equal sample, AuthForm.envelope(JSON.generate(sample))
    [sample.except('key'), sample.merge('other'=>'value'), sample.merge('id'=>'f' * 63),
     sample.merge('iv'=>'!' * 16), sample.merge('iv'=>encoded(11)), sample.merge('key'=>encoded(43)),
     sample.merge('key'=>'!' * 60), sample.merge('data'=>encoded(16)), sample.merge('data'=>'!' * 24),
     sample.merge('data'=>encoded(AuthForm::CIPHERTEXT_LIMIT + 1))].each do |bad|
      assert_raises(AuthForm::Invalid) { AuthForm.envelope(JSON.generate(bad)) }
    end
  end

  def test_certificate_forms_keep_the_existing_larger_management_limit
    sample = envelope.merge('data'=>encoded(AuthForm::CIPHERTEXT_LIMIT))
    raw = JSON.generate(sample)
    assert_operator raw.bytesize, :>, AuthForm::LIMIT
    assert_equal sample, AuthForm.envelope(raw)
    assert_raises(AuthForm::Invalid) { AuthForm.parse("_sealed=#{raw}", 'application/x-www-form-urlencoded') }
  end
end
