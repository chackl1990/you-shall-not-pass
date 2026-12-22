# frozen_string_literal: true

require 'rubygems/package'
require 'stringio'
require 'zlib'

# The caller verifies the registry digest first and owns a private staging
# directory. Discard that entire directory if any layer fails validation.
class RubyLayer
  class Invalid < IOError; end

  MAX_ARCHIVE = 128 * 1024 * 1024
  MAX_EXPANDED = 1024 * 1024 * 1024
  MAX_FILE = 256 * 1024 * 1024
  MAX_ENTRIES = 100_000
  MAX_METADATA = 64 * 1024
  MAX_LINKS = 4096
  ZERO = ("\0" * 512).b.freeze
  PREFIX = %w[usr local].freeze

  def self.extract(archive, target)
    File.open(archive, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |file|
      raise Invalid unless file.stat.file? && file.size.between?(1, MAX_ARCHIVE)
      # GzipReader buffers optional filename and comment fields before its
      # first read. Keep these bounded just like the tar metadata below.
      header = file.pread(MAX_METADATA, 0)
      flags = header.getbyte(3)
      raise Invalid unless flags && (flags & 4).zero?
      offset = 10
      [8, 16].each do |field|
        next if (flags & field).zero?
        finish = header.index("\0", offset)
        raise Invalid unless finish
        offset = finish + 1
      end
      Zlib::GzipReader.wrap(file) do |gzip|
        new(gzip, target).unpack
        raise Invalid unless gzip.unused.to_s.empty? && file.eof?
      end
    end
    true
  rescue Zlib::Error, ArgumentError, SystemCallError, EOFError, Gem::Package::TarInvalidError
    raise Invalid, 'Invalid Ruby image layer or staging directory.'
  end

  def initialize(io, target)
    @io = io
    @root = File.expand_path(target)
    stat = File.lstat(@root)
    raise Invalid unless stat.directory? && stat.owned? && (stat.mode & 0o7077).zero? && File.realpath(@root) == @root
    @remaining = MAX_EXPANDED
    @directories = 0
    @links = {}
    @metadata = {}
  end

  def unpack
    MAX_ENTRIES.times do
      block = read(512)
      if block == ZERO
        raise Invalid unless @metadata.empty? && read(512) == ZERO
        # Consume gzip's trailer (CRC and length) and allow only tar padding.
        padding = @io.read(MAX_METADATA + 1)
        if padding
          raise Invalid unless padding.bytesize <= [@remaining, MAX_METADATA].min &&
                               (padding.bytesize % 512).zero? && padding.delete("\0").empty?
        end
        install_links
        return
      end
      header = Gem::Package::TarHeader.from(StringIO.new(block))
      checksum = block.sum(32) - block.byteslice(148, 8).sum(32) + 8 * 32
      raise Invalid unless header.magic == 'ustar' && header.checksum == checksum && header.size <= MAX_FILE
      case header.typeflag
      when 'x', 'K', 'L'
        raise Invalid if header.size > MAX_METADATA
        extension(header.typeflag, read(header.size))
      when '0', '1', '2', '5'
        entry(header)
        @metadata.clear
      else
        raise Invalid
      end
      raise Invalid unless read((-header.size) % 512).delete("\0").empty?
    end
    raise Invalid
  end

  private

  def read(length)
    @remaining -= length
    raise Invalid if @remaining.negative?
    bytes = @io.read(length)
    raise Invalid unless bytes&.bytesize == length
    bytes
  end

  # Go's tar writer uses local PAX records for long names and timestamps.
  # GNU long names and links apply to the following entry as well.
  def extension(type, data)
    @metadata[:pending] = true
    if type != 'x'
      key = type == 'L' ? 'path' : 'linkpath'
      raise Invalid if @metadata.key?(key) || !data.end_with?("\0")
      @metadata[key] = data.delete_suffix("\0")
      return
    end
    offset = 0
    while offset < data.bytesize
      length = data.match(/\G([1-9]\d{0,4}) /, offset)
      raise Invalid unless length
      finish = offset + length[1].to_i
      raise Invalid unless finish > length.end(0) && data.getbyte(finish - 1) == 10
      key, separator, value = data.byteslice(length.end(0)...(finish - 1)).partition('=')
      raise Invalid if separator.empty?
      case key
      when 'path', 'linkpath'
        raise Invalid if @metadata.key?(key)
        @metadata[key] = value
      when 'mtime', 'ctime', 'atime', 'uid', 'gid', 'uname', 'gname', /\ASCHILY\.xattr\./
        # Never restore ownership, timestamps or extended attributes.
      else
        raise Invalid
      end
      offset = finish
    end
  end

  def parts(name, directory: false)
    raise Invalid if name.empty? || name.bytesize > 1024 || name.match?(/[[:cntrl:]\\]/)
    return [] if directory && %w[. ./].include?(name)
    name = name.delete_prefix('./')
    name = name.delete_suffix('/') if directory
    path = name.split('/', -1)
    raise Invalid if path.empty? || path.length > 64 ||
                     path.any? { |part| part.empty? || part == '.' || part == '..' || part.bytesize > 255 }
    path
  end

  def entry(header)
    directory = header.typeflag == '5'
    link = %w[1 2].include?(header.typeflag)
    raise Invalid if header.typeflag != '0' && header.size != 0
    raise Invalid if !link && @metadata.key?('linkpath')
    name = @metadata['path'] || [header.prefix, header.name].reject(&:empty?).join('/')
    path = parts(name, directory: directory)
    # Do not silently lose OCI deletions affecting the selected subtree.
    raise Invalid if path == ['usr'] && !directory
    raise Invalid if %w[.wh..wh..opq .wh.usr usr/.wh..wh..opq usr/.wh.local].include?(path.join('/'))
    return copy(header.size) unless path.take(2) == PREFIX
    local = path.drop(2)
    raise Invalid if local.any? { |part| part.start_with?('.wh.') }
    return directories(local, create: true) if directory
    raise Invalid if local.empty?
    file = local.pop
    dest = File.join(directories(local, create: true), file)
    raise Invalid if @links.key?(dest)
    if link
      name = @metadata['linkpath'] || header.linkname
      raise Invalid if @links.size >= MAX_LINKS || name.bytesize > 1024
      @links[dest] = [header.typeflag, +''.b << name]
    else
      # A later layer may replace a regular file. Never truncate a shared
      # inode, follow a symlink, or copy setuid/setgid permissions.
      if (previous = stat(dest))
        raise Invalid unless previous.file?
        File.unlink(dest)
      end
      mode = (header.mode & 0o111).zero? ? 0o600 : 0o700
      File.open(dest, File::WRONLY | File::CREAT | File::EXCL | File::NOFOLLOW, mode) do |out|
        copy(header.size, out)
      end
    end
  end

  def copy(size, out = nil)
    while size.positive?
      chunk = read([size, 64 * 1024].min)
      out&.write(chunk)
      size -= chunk.bytesize
    end
  end

  def stat(path)
    File.lstat(path)
  rescue Errno::ENOENT
    nil
  end

  def directories(parts, create: false)
    parts.reduce(@root) do |dir, part|
      path = File.join(dir, part)
      raise Invalid if @links.key?(path)
      if (existing = stat(path))
        raise Invalid unless existing.directory?
      else
        raise Invalid unless create && (@directories += 1) <= MAX_ENTRIES
        Dir.mkdir(path, 0o700)
      end
      path
    end
  end

  def install_links
    # Tar hard links are archive-relative. Require an internal regular file.
    @links.each do |dest, (type, name)|
      next unless type == '1'
      source = parts(name)
      raise Invalid unless source.take(2) == PREFIX && source.length > 2
      file = source.pop
      path = File.join(directories(source.drop(2)), file)
      raise Invalid unless File.lstat(path).file?
      File.link(path, dest)
    end
    # Support forward references and chains such as libruby.so -> libruby.so.4.0.
    # A relative link may climb only within its actual containing directory.
    @links.each do |dest, (type, name)|
      next unless type == '2'
      parent = dest.delete_prefix(@root + '/').split('/')[0...-1]
      suffix = name.delete_prefix('./')
      while suffix.start_with?('../')
        raise Invalid unless parent.pop
        suffix = suffix.delete_prefix('../')
      end
      source = parent + parts(suffix)
      file = source.pop
      path = File.join(directories(source), file)
      raise Invalid unless @links.key?(path) || File.lstat(path).file?
      File.symlink(name, dest)
    end
    @links.each_key do |dest|
      resolved = File.realpath(dest)
      raise Invalid unless resolved.start_with?(@root + '/') && File.file?(resolved)
    end
  end
end
