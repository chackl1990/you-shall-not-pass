# frozen_string_literal: true

# QR Model 2, byte mode. No user text is interpolated into SVG.
class EnrollmentQR
  # Version, correction level bits, parity bytes per block, short block
  # count, short data length and long block count (ISO/IEC 18004).
  BLOCKS = [
    [10,2,28,6,15,2], [12,2,28,7,14,4], [16,2,30,3,15,13],
    [20,2,28,15,15,10], [25,2,30,22,15,13], [30,2,30,23,15,25],
    [35,2,30,22,15,41], [40,2,30,20,15,61], [40,1,30,19,118,6]
  ].each(&:freeze).freeze

  def self.svg(uri)
    rows = new(uri).matrix
    width = rows.size + 8
    path = +''
    rows.each_with_index do |row,y|
      row.join.scan(/1+/) do |run|
        path << "M#{Regexp.last_match.begin(0)+4} #{y+4}h#{run.size}v1h-#{run.size}z"
      end
    end
    %(<svg xmlns="http://www.w3.org/2000/svg" width="260" height="260" viewBox="0 0 #{width} #{width}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="white"/><path d="#{path}"/></svg>)
  end

  def initialize(text)
    layout = BLOCKS.find { |_,_,_,a,n,b| a*n + b*(n+1) >= text.bytesize + 3 }
    raise ArgumentError, 'Authenticator label too long' unless layout
    @version, @level, parity, count, length, extra = layout
    @size = @version * 4 + 17
    @pattern = Array.new(@size) { Array.new(@size) }
    lengths = [length]*count + [length+1]*extra
    @bits = codewords(text, lengths, parity).pack('C*').unpack1('B*')
    patterns
  end

  def matrix
    (0..7).lazy.map { |mask| draw(mask) }.min_by { |rows| penalty(rows) }
  end

  private

  # Reed-Solomon over GF(256), primitive polynomial x^8+x^4+x^3+x^2+1.
  EXP = []
  LOG = Array.new(256)
  value = 1
  255.times do |i|
    EXP << value
    LOG[value] = i
    value <<= 1
    value ^= 0x11d if value >= 256
  end
  EXP.concat(EXP).freeze
  LOG.freeze

  def codewords(text, lengths, parity)
    # All supported versions use a 16-bit byte count. Append four zero terminator bits.
    data = ['0100' + format('%016b',text.bytesize) + text.unpack1('B*') + '0000'].pack('B*').bytes
    (lengths.sum-data.size).times { |i| data << (i.even? ? 236 : 17) }
    blocks = lengths.map { |length| data.shift(length) }
    generator = [1]
    parity.times do |i|
      next_gen = generator + [0]
      generator.each_with_index { |c,j| next_gen[j+1] ^= EXP[LOG[c]+i] unless c.zero? }
      generator = next_gen
    end
    factors = generator.drop(1).map { |c| LOG.fetch(c) }
    checks = blocks.map do |block|
      remainder = Array.new(parity,0)
      block.each do |byte|
        factor = LOG[byte ^ remainder.shift]
        remainder << 0
        next unless factor
        factors.each_with_index { |power,i| remainder[i] ^= EXP[power+factor] }
      end
      remainder
    end
    (0...lengths.max).flat_map { |i| blocks.filter_map { |b| b[i] } } + checks.transpose.flatten
  end

  def square(x,y,radius)
    (-radius..radius).each do |dy|
      (-radius..radius).each do |dx|
        next unless (x+dx).between?(0,@size-1) && (y+dy).between?(0,@size-1)
        @pattern[y+dy][x+dx] = yield([dx.abs,dy.abs].max) ? 1 : 0
      end
    end
  end

  def bch(number, polynomial)
    bits = number << (polynomial.bit_length-1)
    rest = bits
    while rest.bit_length >= polynomial.bit_length
      rest ^= polynomial << (rest.bit_length-polynomial.bit_length)
    end
    bits | rest
  end

  def patterns
    last = @size-7
    [[3,3],[3,@size-4],[@size-4,3]].each { |x,y| square(x,y,4) { |d| d == 3 || d <= 1 } }
    count = @version/7 + 2
    step = @version == 32 ? 26 : ((@size-13 + 2*count-3)/(2*count-2))*2
    centers = [6] + (0...count-1).map { |i| last-i*step }
    centers.product(centers).each do |x,y|
      next if @pattern[y][x]
      square(x,y,2) { |d| d != 1 }
    end
    (8...@size-8).each do |i|
      @pattern[6][i] ||= 1-i%2
      @pattern[i][6] ||= 1-i%2
    end
    version = bch(@version,0x1f25)
    18.times do |i|
      x = @size-11+i%3
      @pattern[x][i/3] = @pattern[i/3][x] = version[i]
    end
    format_bits(@pattern,0)
    @positions = []
    x = @size-1
    upwards = true
    while x > 0
      x -= 1 if x == 6
      @size.times do |index|
        y = upwards ? @size-1-index : index
        [x,x-1].each { |col| @positions << [col,y] unless @pattern[y][col] }
      end
      upwards = !upwards
      x -= 2
    end
  end

  def format_bits(rows,mask)
    bits = bch(@level*8+mask,0x537) ^ 0x5412
    15.times do |i|
      y = i < 6 ? i : (i < 8 ? i+1 : @size-15+i)
      x = i < 8 ? @size-1-i : (i == 8 ? 7 : 14-i)
      rows[y][8] = rows[8][x] = bits[i]
    end
    rows[@size-8][8] = 1
  end

  def draw(mask)
    rows = @pattern.map(&:dup)
    format_bits(rows,mask)
    @positions.each_with_index do |(x,y),index|
      flip = case mask
             when 0 then (x+y).even?
             when 1 then y.even?
             when 2 then x%3 == 0
             when 3 then (x+y)%3 == 0
             when 4 then (y/2+x/3).even?
             when 5 then (x*y)%6 == 0
             when 6 then ((x*y)%2+(x*y)%3).even?
             when 7 then ((x+y)%2+(x*y)%3).even?
             end
      rows[y][x] = (@bits.getbyte(index) == 49 ? 1 : 0) ^ (flip ? 1 : 0)
    end
    rows
  end

  def penalty(rows)
    score = (20*rows.sum(&:sum)-10*@size*@size).abs / (@size*@size) * 10
    rows.each_cons(2) do |a,b|
      (1...@size).each { |i| score += 3 if a[i] == b[i] && a[i] == a[i-1] && a[i] == b[i-1] }
    end
    (rows+rows.transpose).each do |row|
      line = row.join
      line.scan(/0{5,}|1{5,}/) { |run| score += run.size-2 }
      score += 40*line.scan(/(?=10111010000|00001011101)/).length
    end
    score
  end
end
