# frozen_string_literal: true

require 'minitest/autorun'
require 'tmpdir'
require_relative '../lib/live_traffic'

class LiveTrafficTest < Minitest::Test
  def setup
    @tmp = Dir.mktmpdir('live-traffic')
    @path = File.join(@tmp, 'access.log')
    @now = Time.utc(2026, 12, 21, 14, 30).to_i
    @host = 'hosts:2'
    @stream = 'streams:6'
  end

  def teardown
    @meter&.close
    FileUtils.remove_entry(@tmp)
  end

  def start
    @meter = Logbook.stub(:active, @path) { LiveTraffic.new }
  end

  def line(scope: @host, at: @now - 1, bytes: 42, status: 200, duration: 0.125)
    JSON.generate(scope: scope, status: status, bytes: bytes, time: Time.at(at).utc.iso8601,
                  duration: duration, ip: '192.0.2.1', host: 'private.example') + "\n"
  end

  def append(lines, file = @path)
    File.open(file, 'ab') { |io| io.write(lines) }
  end

  def sample(*scopes, now: @now)
    @meter.snapshot(scopes: scopes, now: now)
  end

  def test_cold_start_ignores_complete_and_partial_existing_records
    half = line.bytesize / 2
    append(line + line[0...half])
    start
    append(line[half..] + line(status: 401))
    3.times { @meter.tick(now: @now) }
    assert_equal({ requests: 1, bytes: 42, received: 0, client_errors: 1, server_errors: 0,
                   timed_requests: 1, duration_seconds: 0.125 }, @meter.totals)
    assert_equal 0.1, sample(@host)[:requests_per_second]
    assert_equal 1, Dir.children(@tmp).size
  end

  def test_completed_seconds_are_filtered_to_current_assignments
    start
    append(line(at: @now - 10, duration: 0.250, status: 429) + line(status: 503, duration: nil) +
           line(scope: @stream, bytes: 100, duration: 0.125) + line(scope: 'hosts:12', bytes: 999) +
           line(at: @now, status: 500))
    @meter.tick(now: @now)
    assert_equal({ requests_per_second: 0.3, bytes_per_second: 18.4, received_per_second: 0.0, client_errors: 1,
                   server_errors: 1, average_ms: 187.5, window_seconds: 10 },
                 sample(@host, @stream, @host))
    assert_equal 0.2, sample(@host)[:requests_per_second]
    assert_equal 0.0, sample[:requests_per_second]
    assert_nil sample[:average_ms]
    @meter.tick(now: @now + 1)
    assert_equal 2, sample(@host, now: @now + 1)[:server_errors]
    assert_equal 0, sample(@host, now: @now + 1)[:client_errors]
    @meter.tick(now: @now + 11)
    assert_equal 0.0, sample(@host, now: @now + 11)[:requests_per_second]
    assert_equal 5, @meter.totals[:requests]
    refute_match(/private|192\.0|hosts:|streams:/, [sample(@host), @meter.totals].inspect)
  end

  def test_native_deltas_handle_resets_and_new_scopes_without_changing_samples
    start
    append('')
    build = lambda do |n|
      LiveTraffic::RESPONSE_FIELDS.merge(requests:n, success:n, bytes:10*n,
                                         timed_requests:n, duration_seconds:n*0.25).freeze
    end
    @meter.native_sample(true, {@host=>build.call(10)}, @now - 6)
    @meter.native_sample(true, {@host=>build.call(12)}, @now - 4)
    @meter.native_sample(true, {@host=>build.call(1), @stream=>build.call(3)}, @now)
    @meter.tick(now:@now)
    assert_equal 0.3, sample(@host)[:requests_per_second]
    assert_equal 0.6, sample(@host, @stream)[:requests_per_second]
    assert_equal 6.0, sample(@host, @stream)[:bytes_per_second]
    assert_equal 250, sample(@host, @stream)[:average_ms]
    assert_equal [0,1,0,0,0], @meter.host_counts.fetch(2)
  end

  def test_sampling_boundary_does_not_drop_the_first_request_of_the_new_second
    start
    append(line(at: @now + 1))
    @meter.tick(now: @now)
    assert_equal 1, @meter.totals[:requests]
    assert_equal 0.0, sample(@host, now: @now + 1)[:requests_per_second]
    @meter.tick(now: @now + 2)
    assert_equal 0.1, sample(@host, now: @now + 2)[:requests_per_second]
  end

  def test_rotation_retains_old_partial_line_and_late_writes
    start
    append(line + line[0...10])
    @meter.tick(now: @now)
    old = File.join(@tmp, 'rotated.log')
    File.rename(@path, old)
    append(line(status: 503))
    @meter.tick(now: @now + 1)
    append(line[10..] + line(status: 400), old)
    append(line, @path)
    @meter.tick(now: @now + 2)
    assert_equal 5, @meter.totals[:requests]
    assert_equal 0.5, sample(@host, now: @now + 2)[:requests_per_second]
    assert_equal 1, @meter.totals[:server_errors]
    assert_equal 1, @meter.totals[:client_errors]
    @meter.tick(now: @now + 12)
    assert_equal 5, @meter.totals[:requests]
  end

  def test_missing_stale_or_unsafe_log_has_no_live_reading
    start
    @meter.tick(now: @now)
    assert_nil sample(@host)
    append(line)
    @meter.tick(now: @now)
    assert_nil sample(@host, now: @now + 5)
    assert_nil sample(@host, now: @now - 1)
    File.unlink(@path)
    File.write(File.join(@tmp, 'foreign'), line)
    File.symlink('foreign', @path)
    @meter.tick(now: @now + 1)
    assert_nil sample(@host, now: @now + 1)
    assert_equal 1, @meter.totals[:requests]
  end

  def test_truncate_discards_partial_state_even_if_file_regrew
    start
    append(line + line[0...15])
    @meter.tick(now: @now)
    File.write(@path, line(status: 404) + line(status: 404))
    @meter.tick(now: @now)
    assert_equal 3, @meter.totals[:requests]
    assert_equal 2, @meter.totals[:client_errors]
    File.truncate(@path, 0)
    @meter.tick(now: @now)
    append(line)
    @meter.tick(now: @now)
    assert_equal 4, @meter.totals[:requests]
  end

  def test_projection_and_oversized_input
    start
    %w[admin default health hosts:0 hosts:x hosts:01 streams:-1 streams:1:2].each { |scope| append(line(scope: scope)) }
    append("invalid JSON\n{bad}\n" + line(status: 700) + line(bytes: -1))
    append('x' * LiveTraffic::Tail::MAX_LINE)
    @meter.tick(now: @now)
    append(line + line(duration: 'private'))
    @meter.tick(now: @now)
    assert_equal 1, @meter.totals[:requests]
    assert_equal 0, @meter.totals[:timed_requests]
    assert_nil sample(@host)[:average_ms]
  end

  def angie_line(scope: @host, at: @now - 1, code: 200, bytes: 42, duration: '0.125', ip: '192.0.2.1', method: 'GET')
    %Q({"scope":"#{scope}","ip":"#{ip}","time":"#{at}.123","method":"#{method}","bytes":#{bytes},"duration":#{duration},"status":#{code}}\n)
  end

  def test_gateway_failures_only_skip_country_counters
    start
    events = []
    countries = Object.new
    countries.define_singleton_method(:record) { |event, peer| events << [event, peer] }
    rows = [502, 504].flat_map do |status|
      [0, 1].map do |gateway|
        event = JSON.parse(angie_line(code: status)).merge('gateway'=>gateway)
        row = JSON.generate(event) + "\n"
        assert LiveTraffic::ANGIE_LINE.match?(row)
        status == 502 ? row : row.insert(1, ' ')
      end
    end
    append(rows.join + angie_line(code: 500))
    Logbook.stub(:countries, countries) { @meter.tick(now: @now, hosts: [2]) }
    assert_equal [[:host_5xx, '192.0.2.1']] * 3, events
    assert_equal 5, @meter.host_counts[2].last
    assert_equal 5, @meter.totals[:server_errors]
  end

  def test_angie_fast_path_matches_json_across_hosts_and_partial_reads
    start
    codes = [101, 200, 307, 404, 503]
    rows = codes.map { |code| angie_line(code:code) }
    rows << angie_line(ip:'', method:'', scope:'hosts:9')
    rows << angie_line(scope:@stream, duration:'123.456', ip:'2001:db8:0:1:1234:5678:ab12:cd34')
    rows << angie_line(scope:'admin') << angie_line(scope:'default')
    assert rows.all? { |row| LiveTraffic::ANGIE_LINE.match?(row) }
    append(rows.join.delete_suffix("\n"))
    @meter.tick(now:@now, hosts:[2,9])
    append("\n")
    @meter.tick(now:@now, hosts:[2,9])
    assert_equal({2=>[1,1,1,1,1],9=>[0,1,0,0,0]}, @meter.host_counts)
    assert_equal 7, @meter.totals[:requests]
    assert_equal 1, @meter.unassigned[:success]
    assert_equal 1, @meter.unassigned[:requests]
    assert_in_delta 124.081, @meter.totals[:duration_seconds], 1e-8
    hosts = {}
    @meter.snapshot(scopes:[@host], now:@now, hosts:hosts)
    assert_equal [1,1,1,1,1], hosts[@host].values_at(*LiveTraffic::CLASSES)
    append(angie_line(scope:'hosts:9') + angie_line(scope:'hosts:3') + angie_line(scope:@host))
    @meter.tick(now:@now, hosts:[2,3])
    assert_equal({2=>[1,2,1,1,1],3=>[0,1,0,0,0]}, @meter.host_counts)
    @meter.tick(now:@now, hosts:[9])
    assert_equal({9=>[0,0,0,0,0]}, @meter.host_counts)
  end

  def test_standing_connections_only_exclude_duration_in_both_parsers
    start
    events = [angie_line(code:101, duration:'3600.000'),
              angie_line(duration:'1800.000').sub("}\n", ",\"long_lived\":1}\n"),
              line(status:200, duration:900).sub("}\n", ",\"long_lived\":1}\n"),
              line(status:101, duration:7200),
              angie_line(code:400, duration:'0.250').sub("}\n", ",\"long_lived\":0}\n"),
              line(status:200, duration:20)]
    assert LiveTraffic::ANGIE_LINE.match?(events[1])
    append(events.join)
    @meter.tick(now:@now, hosts:[2])
    assert_equal 6, @meter.totals[:requests]
    assert_equal 252, @meter.totals[:bytes]
    assert_equal 2, @meter.totals[:timed_requests]
    assert_in_delta 20.25, @meter.totals[:duration_seconds]
    assert_equal 10_125, sample(@host)[:average_ms]
    assert_equal [2,3,0,1,0], @meter.host_counts.fetch(2)
  end

  def test_strict_angie_fields_and_legacy_parser
    start
    invalid = [angie_line(scope:'hosts:02'), angie_line(scope:'streams:0'),
               angie_line(bytes:2**53 + 1), angie_line(bytes:-1), angie_line(bytes:'043'),
               angie_line(code:600), angie_line(at:@now + 2), angie_line(duration:'00.333'),
               angie_line.chomp + "junk\n", angie_line(method:'broken"field')]
    append(invalid.join)
    @meter.tick(now:@now, hosts:[2])
    assert_equal 0, @meter.totals[:requests]
    valid = [angie_line(bytes:2**53), angie_line(method:'custom'), line(status:403)]
    append(valid.join)
    @meter.tick(now:@now, hosts:[2])
    assert_equal 3, @meter.totals[:requests]
    assert_equal 2**53+84, @meter.totals[:bytes]
    assert_equal [0,2,0,1,0], @meter.host_counts[2]
  end

  def test_oversize_split_and_chunk_boundary_preserve_next_record
    start
    text = angie_line
    n = LiveTraffic::Tail::MAX_BYTES / text.bytesize
    append(text * (n + 2))
    @meter.tick(now:@now, interval:3, hosts:[2])
    assert_equal n + 2, @meter.totals[:requests]
    append('z' * (LiveTraffic::Tail::MAX_LINE - 1))
    @meter.tick(now:@now)
    append(text + text[0..8])
    @meter.tick(now:@now)
    append(text[9..])
    @meter.tick(now:@now)
    assert_equal n + 3, @meter.totals[:requests]
  end

  def test_bounded_catchup_and_concurrent_readers
    start
    count = LiveTraffic::Tail::MAX_LINES + 20
    append(line * count)
    @meter.tick(now: @now)
    assert_operator @meter.totals[:requests], :<, count
    assert_nil sample(@host)
    readers = 3.times.map do
      Thread.new do
        10.times do
          @meter.tick(now: @now)
          @meter.totals[:bytes] = -1
          sample(@host)
        end
      end
    end
    readers.each(&:value)
    assert_equal count, @meter.totals[:requests]
    assert_equal count * 42, @meter.totals[:bytes]
    assert_equal count.fdiv(10), sample(@host)[:requests_per_second]
  end
end
