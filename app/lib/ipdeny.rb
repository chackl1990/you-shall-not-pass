# frozen_string_literal: true

require 'ipaddr'
require 'digest/sha2'

# IPdeny publishes the same country allocations as individual zones and as
# two bulk archives. Never extract downloaded archive paths to the filesystem.
class IPdeny
  URLS = [
    'https://www.ipdeny.com/ipblocks/data/countries/all-zones.tar.gz',
    'https://www.ipdeny.com/ipv6/ipaddresses/blocks/ipv6-all-zones.tar.gz'
  ].freeze
  INTERVAL = 6 * 3600
  MAGIC = 'IPD1'.b.freeze
  MAX = 32 * 1024 * 1024
  CORE = %w[AT AU BR CA CH CN DE FR GB IN JP US].freeze

  def self.compile(tar, width)
    require 'rubygems/package'
    require 'stringio'
    records = []
    countries = {}
    Gem::Package::TarReader.new(StringIO.new(tar)) do |archive|
      archive.each do |entry|
        next if entry.directory?
        next unless entry.file?
        match = %r{(?:\A|/)([a-z]{2})\.zone\z}i.match(entry.full_name)
        next unless match
        code = match[1].upcase
        # The ZZ zone contains parent allocations spanning many countries.
        next if code == 'ZZ' || entry.size.zero?
        raise ArgumentError if countries.key?(code) || entry.size > MAX
        countries[code] = true
        entry.read.each_line(chomp: true) do |line|
          next if line.empty? || line.start_with?('#')
          if width == 4
            octets = %r{\A(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/(\d{1,2})\z}.match(line)
            raise ArgumentError unless octets
            a, b, c, d, prefix = octets.captures.map!(&:to_i)
            raise ArgumentError unless (a | b | c | d) <= 255 && prefix.between?(1, 32)
            start = (a << 24) | (b << 16) | (c << 8) | d
            mask = (1 << (32 - prefix)) - 1
            raise ArgumentError unless (start & mask).zero?
            records << ([start, start | mask].pack('NN') << code)
          else
            raise ArgumentError unless line.bytesize <= 50 && line.match?(%r{\A[0-9a-fA-F:]+/[1-9]\d{0,2}\z})
            network = IPAddr.new(line)
            raise ArgumentError unless network.ipv6?
            range = network.to_range
            records << (range.begin.hton << range.end.hton << code)
          end
          raise ArgumentError if records.length > 1_000_000
        end
      end
    end
    raise ArgumentError unless countries.length >= 180 && (CORE - countries.keys).empty?
    packed = +''.b
    records.sort!.each do |row|
      start = row.byteslice(0, width)
      raise ArgumentError if !packed.empty? && start <= packed.byteslice(-width - 2, width)
      packed << row
    end
    raise ArgumentError if packed.empty?
    packed
  end

  def self.encode(v4, v6)
    body = [v4.bytesize].pack('N') << v4 << v6
    MAGIC + Digest::SHA256.digest(body) + body
  end

  def initialize(bytes)
    raise ArgumentError unless bytes.start_with?(MAGIC) && bytes.bytesize.between?(40, MAX * 2)
    raise ArgumentError unless Digest::SHA256.digest(bytes.byteslice(36..)) == bytes.byteslice(4, 32)
    @split = 40 + bytes.unpack1('N', offset: 36)
    raise ArgumentError unless @split > 40 && @split < bytes.bytesize &&
                               ((@split - 40) % 10).zero? && ((bytes.bytesize - @split) % 34).zero?
    @bytes = bytes.freeze
  end

  # Fixed-width records sorted by the network bytes. Only the matching
  # country is materialized, with no array of Ruby objects kept per range.
  def lookup(address)
    key = address.hton
    width = key.bytesize
    stride = width * 2 + 2
    from, to = width == 4 ? [40, @split] : [@split, @bytes.bytesize]
    lo = 0
    hi = (to - from) / stride
    while lo < hi
      mid = (lo + hi) / 2
      offset = from + mid * stride
      if @bytes.byteslice(offset, width) > key
        hi = mid
      elsif @bytes.byteslice(offset + width, width) < key
        lo = mid + 1
      else
        return @bytes.byteslice(offset + stride - 2, 2)
      end
    end
    nil
  end
end
