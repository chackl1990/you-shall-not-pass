# frozen_string_literal: true

require 'etc'

class ResourceStats
  HZ = Etc.sysconf(Etc::SC_CLK_TCK)
  PAGE = Etc.sysconf(Etc::SC_PAGESIZE)

  def initialize(cgroup: '/sys/fs/cgroup', procfs: '/proc')
    @cg, @proc = cgroup, procfs
    @previous = {}
  end

  def read(path)
    File.read(path, 8192)
  rescue SystemCallError
    nil
  end

  def sample(pid, now: Process.clock_gettime(Process::CLOCK_MONOTONIC))
    result = {}
    if pid
      children = read("#{@proc}/#{pid}/task/#{pid}/children").to_s.split.grep(/\A\d+\z/)
      rows = [pid, *children].filter_map do |id|
        data = read("#{@proc}/#{id}/stat")&.rpartition(') ')&.last&.split
        next unless data && data.length >= 22
        ["#{id}:#{data[19]}", (data[11].to_i + data[12].to_i).fdiv(HZ), data[21].to_i * PAGE]
      end
      unless rows.empty?
        result[:nginx_rss_bytes] = rows.sum(&:last)
        diff = rows.sum { |id,t,_| [t - @previous.fetch(id,t),0].max }
        result[:nginx_cpu_percent] = (100 * diff / (now - @last)).round(2) if @last && now > @last
        @previous = rows.to_h { |id,t,_| [id,t] }
        @last = now
      end
    end
    if (usec = read("#{@cg}/cpu.stat")&.[](/^usage_usec (\d+)/,1))
      cpu = usec.to_i / 1e6
      if @cpu && cpu >= @cpu && now > @stamp
        result[:container_cpu_percent] = (100 * (cpu - @cpu) / (now - @stamp)).round(2)
      end
      result[:container_cpu_seconds_total] = @cpu = cpu
      @stamp = now
    end
    {'memory.current'=>:container_memory_bytes,'memory.max'=>:container_memory_limit_bytes}.each do |file,key|
      value = read("#{@cg}/#{file}")&.strip
      result[key] = value.to_i if value&.match?(/\A\d+\z/)
    end
    result
  end
end
