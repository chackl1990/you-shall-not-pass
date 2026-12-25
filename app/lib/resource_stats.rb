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

  # Linux CPUCLOCK_SCHED counts CPU time across all threads of one PID.
  # Keep the clock source in the key to avoid spikes if /proc is the fallback.
  def process_seconds(pid)
    return unless @proc == '/proc' && RUBY_PLATFORM.include?('linux')
    Process.clock_gettime((~Integer(pid) << 3) | 2, :nanosecond).fdiv(1_000_000_000)
  rescue SystemCallError, NotImplementedError
    nil
  end

  def sample(pid, public_pid: nil, relay_pid: nil, now: Process.clock_gettime(Process::CLOCK_MONOTONIC))
    result = {}
    groups = {ruby_management: [Process.pid], ruby_public: [public_pid].compact}
    groups[:ruby_relay] = [relay_pid] if relay_pid
    remote = @proc == '/proc' && defined?(Supervisor) && Supervisor.connected? && Isolation.states[:management]
    stats = Supervisor.metrics(public_pid, relay_pid) if remote
    if pid && remote
      groups[:nginx] = [pid, *(stats || {}).filter_map { |child, data| child if data.first.to_i == pid }]
    elsif pid
      children = read("#{@proc}/#{pid}/task/#{pid}/children").to_s.split.grep(/\A\d+\z/)
      groups[:nginx] = [pid, *children]
    end
    current = {}
    groups.each do |group, ids|
      rss = delta = nil
      ids.each do |id|
        if remote
          next unless stats && stats[id]
          _, user, kernel, start, pages = stats[id]
        else
          # RSS is field 22 after the process name. Leave the unused tail unsplit.
          data = read("#{@proc}/#{id}/stat")&.rpartition(') ')&.last&.split(' ', 23)
          next unless data && data.length >= 22
          user, kernel, start, pages = data.values_at(11, 12, 19, 21)
        end
        precise = process_seconds(id)
        key = "#{id}:#{start}:#{precise ? 'clock' : 'ticks'}"
        cpu = current[key] = precise || (user.to_i + kernel.to_i).fdiv(HZ)
        rss = rss.to_i + pages.to_i * PAGE
        delta = delta.to_f + [cpu - @previous.fetch(key, cpu), 0].max
      end
      next unless rss
      result[:"#{group}_rss_bytes"] = rss
      result[:"#{group}_cpu_percent"] = (100 * delta / (now - @last)).round(2) if @last && now > @last
    end
    @previous, @last = current, now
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
