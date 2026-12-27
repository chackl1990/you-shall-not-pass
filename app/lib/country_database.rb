# frozen_string_literal: true

require 'ipaddr'

# Country projection of the MaxMind DB v2 format. Each owner serializes
# lookups and replacement under its own lock. Never deserialize arbitrary
# record trees or follow pointers in fields that the gateway doesn't use.
class CountryDatabase
  MARKER = "\xab\xcd\xefMaxMind.com".b
  PAGE = 16_384
  PAGES = 64
  POINTER_BIAS = [0,2048,526_336,0].freeze
  attr_reader :database_type

  def initialize(path)
    @file = File.open(path, 'rb')
    @size = @file.stat.size
    @pages = {}
    tail = [@size, 131_072 + MARKER.bytesize].min
    index = @file.pread(tail, @size-tail).rindex(MARKER)
    invalid unless index
    @limit = @size
    @base = @size-tail+index+MARKER.bytesize
    @budget = 4096
    fields = extract(@base, %w[node_count record_size ip_version database_type])
    @nodes, width, @version, @database_type = fields.values_at('node_count','record_size','ip_version','database_type')
    invalid unless @nodes.is_a?(Integer) && @nodes.positive? && [24,28,32].include?(width) &&
                   [4,6].include?(@version) && @database_type.is_a?(String)
    @stride = width / 4
    @limit = @base - MARKER.bytesize
    @base = @stride*@nodes + 16
    invalid unless @base <= @limit && bytes(@base-16,16) == "\0"*16
    @ipv4 = 0
    if @version == 6
      96.times do
        break if @ipv4 >= @nodes
        @ipv4 = branch(@ipv4,0)
      end
    end
  rescue StandardError
    @file&.close
    raise
  end

  def close
    @pages.clear
    @file.close
  end

  def lookup(address)
    ip = address.is_a?(IPAddr) ? address : IPAddr.new(address)
    ip = ip.native if ip.ipv4_mapped?
    ipv4 = ip.ipv4?
    return [nil,0] if !ipv4 && @version == 4
    node = ipv4 ? @ipv4 : 0
    length = ipv4 ? 32 : 128
    number = ip.to_i
    depth = 0
    while node < @nodes && depth < length
      depth += 1
      node = branch(node,number[length-depth])
    end
    return [nil,depth] if node == @nodes
    invalid if node < @nodes+16
    @budget = 4096
    country = extract(@base + node - @nodes - 16, COUNTRY)['country']
    code = country && country['iso_code']
    invalid if code && !(code.is_a?(String) && /\A[A-Z]{2}\z/.match?(code))
    [code,depth]
  end

  private

  COUNTRY = %w[country].freeze
  ISO = %w[iso_code].freeze

  def invalid = raise(ArgumentError, 'Invalid country database')

  def page(pos)
    index = pos / PAGE
    @pages[index] ||= begin
      @pages.shift if @pages.size >= PAGES
      @file.pread(PAGE,index*PAGE)
    end
  end

  def bytes(pos,n)
    invalid if pos.negative? || pos+n > @limit
    return ''.b if n.zero?
    return @file.pread(n,pos) if pos%PAGE+n > PAGE
    page(pos).byteslice(pos%PAGE,n)
  end

  def byte(pos)
    invalid if pos >= @limit
    page(pos).getbyte(pos%PAGE) || invalid
  end

  def integer(pos,n)
    invalid unless n.between?(0,8)
    result = 0
    n.times { |i| result = (result << 8) | byte(pos+i) }
    result
  end

  def branch(node,side)
    pos = node*@stride
    case @stride
    when 6
      pos += side*3
      (byte(pos)<<16) | (byte(pos+1)<<8) | byte(pos+2)
    when 7
      if side.zero?
        ((byte(pos+3) & 240)<<20) | (byte(pos)<<16) | (byte(pos+1)<<8) | byte(pos+2)
      else
        ((byte(pos+3) & 15)<<24) | (byte(pos+4)<<16) | (byte(pos+5)<<8) | byte(pos+6)
      end
    when 8
      pos += side*4
      (byte(pos)<<24) | (byte(pos+1)<<16) | (byte(pos+2)<<8) | byte(pos+3)
    end
  end

  def extract(pos,keys)
    value, = read(pos,keys,0)
    invalid unless value.is_a?(Hash)
    value
  end

  # want is a list of selected map keys, true for a scalar or false to skip.
  def read(pos,want,depth)
    invalid if depth > 24 || (@budget -= 1).negative? || pos < @base
    control = byte(pos)
    pos += 1
    type = control >> 5
    size = control & 31
    if type == 1
      width = (size >> 3)+1
      invalid if pos+width > @limit
      return [nil,pos+width] unless want
      offset = width == 4 ? 0 : (size & 7) << (width*8)
      target = @base + POINTER_BIAS[width-1] + offset + integer(pos,width)
      return [read(target,want,depth+1).first,pos+width]
    end
    if type.zero?
      type = 7 + byte(pos)
      pos += 1
    end
    if size >= 29
      width = size-28
      size = [29,285,65_821][width-1]+integer(pos,width)
      pos += width
    end
    if type == 7
      invalid if want && !want.is_a?(Array)
      map = {} if want
      size.times do
        key,pos = read(pos,!!want,depth+1)
        selected = want && want.include?(key)
        value,pos = read(pos,selected && (key == 'country' ? ISO : true),depth+1)
        if selected
          invalid if map.key?(key)
          map[key] = value
          break if map.size == want.size && depth.zero?
        end
      end
      return [map,pos]
    end
    if type == 11
      invalid if want
      size.times { pos = read(pos,false,depth+1).last }
      return [nil,pos]
    end
    invalid if want.is_a?(Array)
    size = 0 if type == 14
    invalid if pos+size > @limit
    return [nil,pos+size] unless want
    value = case type
            when 2
              invalid if size > 512
              bytes(pos,size)
            when 5,6,9 then integer(pos,size)
            else invalid
            end
    [value,pos+size]
  end
end
