# frozen_string_literal: true

# The relay is the only writer. Copy totals at most once per sample.
class StreamStats
  EMPTY = {active:0, opened_total:0, rejected_total:0, upstream_bytes_total:0, downstream_bytes_total:0}.freeze
  def initialize
    @totals = %w[tcp udp].to_h { |p| [p, EMPTY.dup] }
    @previous = {}
    @enabled = true
  end

  def enabled=(enabled)
    return if @enabled == enabled
    @enabled = enabled
    @previous.clear
  end

  def change(protocol, field, count = 1)
    # Live sockets can span a pause. Keep only the open socket count so a
    # later close still balances its open. Never accumulate traffic while off.
    return unless @enabled || field == :active
    @totals.fetch(protocol)[field] += count
  end

  def sample(now = Process.clock_gettime(Process::CLOCK_MONOTONIC))
    @totals.transform_values(&:dup).each do |protocol, row|
      previous = @previous[protocol]
      @previous[protocol] = [now,row]
      next unless previous && now > previous.first
      %i[upstream downstream].each do |direction|
        field = :"#{direction}_bytes_total"
        row[:"#{direction}_bps"] = ((row[field]-previous.last[field]) / (now-previous.first)).round(1)
      end
    end
  end
end
