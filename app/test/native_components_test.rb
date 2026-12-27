# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/totp'
require_relative '../lib/enrollment_qr'
require_relative '../lib/country_database'
require 'digest'

class NativeComponentsTest < GateTest
  SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'

  def test_rfc6238_sha1_vectors_with_six_digits
    otp = Totp.new(SECRET.downcase)
    {59=>'287082', 1_111_111_109=>'081804', 1_111_111_111=>'050471',
     1_234_567_890=>'005924', 2_000_000_000=>'279037', 20_000_000_000=>'353130'}.each do |time,code|
      assert_equal code, otp.at(time)
    end
    assert_equal 30, otp.verify('287082',seconds:60)
    assert_equal 30, otp.verify('287082',seconds:29)
    assert_nil otp.verify('287082',seconds:90)
    assert_nil otp.verify('287082 ',seconds:59)
    assert_raises(ArgumentError) { Totp.new('malformed!') }
    assert_match(/\A[A-Z2-7]{32}\z/,Totp.random)
    assert_equal "otpauth://totp/Authenticator:a%40b%20%2B?secret=#{SECRET}&issuer=Authenticator", Totp.uri(SECRET,'a@b +')
  end

  def test_qr_byte_mode_with_known_matrix
    # Fixed version 10-H, mask 3, compared with an independent encoder.
    qr = EnrollmentQR.new('otpauth://totp/demo')
    assert_equal '060b0727eb3fb283e9e623c68e24e131b234981e947bcf4915fb6194426db1e0',
                 Digest::SHA256.hexdigest(qr.send(:draw,3).join)
    svg = EnrollmentQR.svg(Totp.uri(SECRET,'a<svg>'))
    refute_includes svg,SECRET
    assert_includes svg,'viewBox="0 0 65 65"'
    assert_equal 177, EnrollmentQR.new('x'*1600).send(:draw,0).size
    assert_raises(ArgumentError) { EnrollmentQR.new('x'*3000) }
  end

  def fixture(width,version,record)
    # One node with two terminal records. First data pointer is node_count+16.
    node = {24=>[0,0,17,0,0,1],28=>[0,0,17,0,0,0,1],32=>[0,0,0,17,0,0,0,1]}.fetch(width).pack('C*')
    metadata = "\xe4\x4anode_count\xa1\x01\x4brecord_size\xa1".b + width.chr +
               "\x4aip_version\xa1".b + version.chr + "\x4ddatabase_type\x47Country".b
    file = File.join(@tmp,'test.mmdb')
    File.binwrite(file,node + "\0"*16 + record + CountryDatabase::MARKER + metadata)
    CountryDatabase.new(file)
  end

  def test_country_pointers_ipv4_ipv6_and_absence
    record = "\xe1\x47country\x20\x0b\xe1\x48iso_code\x42AT".b
    [24,28,32].product([4,6]).each do |width,version|
      reader = fixture(width,version,record)
      assert_equal ['AT', version == 4 ? 1 : 0],reader.lookup('8.8.8.8')
      assert_equal reader.lookup('8.8.8.8'),reader.lookup('::ffff:8.8.8.8')
      if version == 4
        assert_equal [nil,1], reader.lookup('200.1.1.1')
        assert_equal [nil,0], reader.lookup('2001::1')
      else
        assert_equal ['AT',1], reader.lookup('2001::1')
        assert_equal [nil,1], reader.lookup('ff01::1')
      end
      reader.close
    end
  end

  def test_country_database_rejects_bad_pointers_and_truncated_values
    ["\x20\x00".b,"\x20\xff".b,"\xe1\x47c".b].each do |record|
      reader = fixture(24,4,record)
      assert_raises(ArgumentError) { reader.lookup('8.8.8.8') }
      reader.close
    end
  end
end
