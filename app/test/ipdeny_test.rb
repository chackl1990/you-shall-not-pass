# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/access'
require 'rubygems/package'
require 'stringio'

class IPdenyTest < GateTest
  def zones(v6, first = 'AT')
    out = StringIO.new(''.b)
    Gem::Package::TarWriter.new(out) do |zip|
      parent = v6 ? "2001::/16\n" : "8.0.0.0/8\n"
      zip.add_file_simple('zz.zone', 0o600, parent.bytesize) { |io| io.write(parent) }
      codes = ([first] + IPdeny::CORE + ('AA'..'IZ').to_a).uniq.first(200)
      codes.each_with_index do |cc, i|
        zone = v6 ? "2001:#{(4096+i).to_s(16)}::/32\n" : "8.42.#{i}.0/24\n"
        zip.add_file_simple("./#{cc.downcase}.zone", 0o600, zone.bytesize) { |io| io.write(zone) }
      end
    end
    out.string
  end

  def test_ipdeny_updates_both_families_once_per_six_hours
    now = Time.utc(2026, 12, 22, 10)
    calls = []
    data = [zones(false), zones(true)]
    fetch = lambda do |url, limit:|
      calls << url
      data.fetch(IPdeny::URLS.index(url))
    end
    Feeds.stub(:sleep, nil) do
      Feeds.stub(:download, fetch) do
        Time.stub(:now, now) { Feeds.tick }
        assert_equal IPdeny::URLS, calls
        assert_equal 'OK', Feeds.source('geoip').get(:status)
        path = Feeds.ipdeny_path
        inode = File.stat(path).ino
        assert_equal 'AT', Feeds.country('8.42.0.255')
        assert_equal 'AU', Feeds.country('8.42.1.0')
        assert_nil Feeds.country('8.42.201.1')
        assert_equal 'AT', Feeds.country('2001:1000::f')
        assert_equal 'AT', Logbook.countries.access_code('8.42.0.1')
        assert_equal 'AT', Logbook.countries.access_code('2001:1000::f')
        assert_equal 'ZZ', Logbook.countries.access_code('::1')
        list = Store.save('lists', Access.validate!('name'=>'AT','type'=>'country','entries'=>['AT']))
        host = {'allow_ids'=>[list['id']], 'default_rule'=>'deny'}
        assert_equal :allow, Access.check(host,'8.42.0.1',scope:'hosts:1')
        assert_equal :deny, Access.check(host,'8.42.1.1',scope:'hosts:1')
        Time.stub(:now, now + 21_599) { Feeds.tick }
        assert_equal 2, calls.length
        Time.stub(:now, now + 21_600) { Feeds.tick }
        assert_equal 4, calls.length
        assert_equal inode, File.stat(path).ino
        data.replace([zones(false, 'DE'), 'incomplete'])
        Time.stub(:now, now + 43_200) { Feeds.tick }
        assert_match(/Failed/, Feeds.source('geoip').get(:status))
        assert_equal inode, File.stat(path).ino
        assert_equal 'AT', Feeds.country('8.42.0.1')
        data[1] = zones(true, 'DE')
        Time.stub(:now, now + 64_800) { Feeds.tick }
        Logbook.countries.check_database
        assert_equal 'DE', Logbook.countries.access_code('8.42.0.1')
        assert_equal 'DE', Feeds.country('2001:1000::1')
        assert_equal :deny, Access.check(host,'8.42.0.1',scope:'hosts:1')
      end
    end
  end
end
