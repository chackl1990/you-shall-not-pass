# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/ruby_layer'

class RubyLayerTest < Minitest::Test
  def setup
    @tmp = Dir.mktmpdir
    @root = File.join(@tmp, 'runtime')
    @archive = File.join(@tmp, 'layer.tar.gz')
    Dir.mkdir(@root, 0o700)
  end

  def teardown
    FileUtils.remove_entry_secure(@tmp)
  end

  def entry(name, content = '', type: '0', mode: 0o644, link: '', prefix: '', size: content.bytesize)
    header = Gem::Package::TarHeader.new(name: name, prefix: prefix, mode: mode, size: size, mtime: 0,
                                         uid: 10001, gid: 10001, typeflag: type, linkname: link)
    header.to_s + content + "\0" * ((-content.bytesize) % 512)
  end

  def pax(key, value)
    pair = " #{key}=#{value}\n"
    n = pair.bytesize + 1
    n = pair.bytesize + n.to_s.size until n == pair.bytesize + n.to_s.size
    "#{n}#{pair}"
  end

  def extract(*entries)
    Zlib::GzipWriter.open(@archive) do |gzip|
      entries.each { |data| gzip.write(data) }
      gzip.write("\0" * 1024)
    end
    RubyLayer.extract(@archive, @root)
  end

  def test_official_layout_permissions_links_and_layer_overlay
    extract(entry('usr/local/etc/gemrc', 'old'))
    library = 'abc' * 50_000
    assert extract(entry('./', type: '5'), entry('usr/local/', type: '5'),
                   entry('var/lib/apt/.wh.lists'), entry('etc/unsafe', 'ignored'),
                   entry('usr/local-copy/ignore'), entry('usr/local/bundle/', type: '5', mode: 0o1777),
                   entry('./usr/local/bin/ruby', 'binary', mode: 0o6755),
                   entry('usr/local/etc/gemrc', 'updated', mode: 0o666),
                   entry('usr/local/lib/libruby.so', type: '2', link: 'libruby.so.4.0'),
                   entry('usr/local/lib/libruby.so.4.0', type: '2', link: 'libruby.so.4.0.10'),
                   entry('libruby.so.4.0.10', library, prefix: 'usr/local/lib'),
                   entry('usr/local/libexec/ruby', type: '2', link: '../bin/ruby'),
                   entry('usr/local/bin/ruby4', type: '1', link: 'usr/local/bin/ruby'))
    assert_equal %w[bin bundle etc lib libexec], Dir.children(@root).sort
    assert_equal ['gemrc'], Dir.children("#{@root}/etc")
    assert_equal 'updated', File.read("#{@root}/etc/gemrc")
    assert_equal library, File.binread("#{@root}/lib/libruby.so")
    assert_equal 'binary', File.read("#{@root}/libexec/ruby")
    assert File.identical?("#{@root}/bin/ruby", "#{@root}/bin/ruby4")
    assert File.stat("#{@root}/bin/ruby").owned?
    %w[bin/ruby bundle etc/gemrc].zip([0o700, 0o700, 0o600]) do |path, mode|
      assert_equal mode, File.stat("#{@root}/#{path}").mode & 0o7777
    end
  end

  def test_pax_and_gnu_long_names
    name = 'x' * 120
    path = "usr/local/lib/ruby/4.0.0/#{name}"
    assert extract(entry('PaxHeaders/file', pax('mtime', '1770000000.1') + pax('path', path), type: 'x'),
                   entry('truncated', 'pax'),
                   entry('././@LongLink', "#{path}.rb\0", type: 'L'), entry('truncated', 'gnu'),
                   entry('PaxHeaders/alias', pax('linkpath', name), type: 'x'),
                   entry('usr/local/lib/ruby/4.0.0/alias', type: '2', link: 'truncated'))
    assert_equal 'pax', File.read("#{@root}/lib/ruby/4.0.0/alias")
    assert_equal 'gnu', File.read("#{@root}/lib/ruby/4.0.0/#{name}.rb")
  end

  def test_traversal_whiteouts_and_unsupported_types
    %w[/usr/local/bin/ruby usr/local/../escape usr/local//escape usr/../usr/local/escape
       usr/local/bin/.wh.ruby usr/local/.wh..wh..opq usr/.wh.local].each do |name|
      assert_raises(RubyLayer::Invalid) { extract(entry(name)) }
    end
    %w[3 4 6 7 S g].each do |type|
      assert_raises(RubyLayer::Invalid) { extract(entry('usr/local/danger', type: type)) }
    end
    assert_raises(RubyLayer::Invalid) do
      extract(entry('PaxHeaders/file', pax('path', 'usr/local/../escape'), type: 'x'), entry('usr/local/file'))
    end
    assert_raises(RubyLayer::Invalid) { extract(entry('pax', '200 path=usr/local/wrong', type: 'x')) }
    refute File.exist?("#{@tmp}/escape")
    assert_empty Dir.children(@root)
  end

  def test_links_cannot_escape_or_redirect_a_write
    outside = File.join(@tmp, 'secret')
    File.write(outside, 'untouched')
    File.symlink(@tmp, "#{@root}/parent")
    File.symlink(outside, "#{@root}/file")
    %w[parent/secret file].each do |name|
      assert_raises(RubyLayer::Invalid) { extract(entry("usr/local/#{name}", 'bad')) }
    end
    assert_raises(RubyLayer::Invalid) do
      extract(entry('usr/local/walk', type: '2', link: '..'), entry('usr/local/walk/secret', 'bad'))
    end
    %w[/etc/passwd ../secret parent/secret file missing].each_with_index do |target, i|
      assert_raises(RubyLayer::Invalid) { extract(entry("usr/local/link#{i}", type: '2', link: target)) }
      refute File.symlink?("#{@root}/link#{i}")
    end
    %w[etc/passwd usr/local/../secret usr/local/file usr/local/parent/secret].each do |target|
      assert_raises(RubyLayer::Invalid) { extract(entry('usr/local/hardlink', type: '1', link: target)) }
    end
    assert_equal 'untouched', File.read(outside)
  end

  def test_pax_link_override_and_symlinked_destination
    assert_raises(RubyLayer::Invalid) do
      extract(entry('usr/local/bin/ruby', 'safe'), entry('pax', pax('linkpath', '../../bad'), type: 'x'),
              entry('usr/local/bin/alias', type: '2', link: 'ruby'))
    end
    refute File.symlink?("#{@root}/bin/alias")
    File.symlink(@root, "#{@tmp}/unsafe")
    assert_raises(RubyLayer::Invalid) { RubyLayer.extract(@archive, "#{@tmp}/unsafe") }
  end

  def test_size_limits_checksum_and_gzip_integrity
    assert_raises(RubyLayer::Invalid) { extract(entry('usr/local/big', size: RubyLayer::MAX_FILE + 1)) }
    assert_raises(RubyLayer::Invalid) { extract(entry('pax', type: 'x', size: RubyLayer::MAX_METADATA + 1)) }
    bad = entry('usr/local/name')
    bad.setbyte(10, 65)
    assert_raises(RubyLayer::Invalid) { extract(bad) }
    extract(entry('usr/local/lib', type: '5'))
    File.truncate(@archive, File.size(@archive) - 4)
    assert_raises(RubyLayer::Invalid) { RubyLayer.extract(@archive, @root) }
    Zlib::GzipWriter.open(@archive) do |gzip|
      gzip.orig_name = 'x' * RubyLayer::MAX_METADATA
      gzip.write("\0" * 1024)
    end
    assert_raises(RubyLayer::Invalid) { RubyLayer.extract(@archive, @root) }
  end
end
