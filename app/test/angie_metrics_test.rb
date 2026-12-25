# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/angie_metrics'

class AngieMetricsTest < GateTest
  def data
    {
      'metric_zones'=>{'ysnp_protocol'=>{'discarded'=>0, 'metrics'=>{'http'=>2, 'https'=>1, 'http2'=>5, 'http3'=>3}}},
      'server_zones'=>{
        'hosts_1'=>{'requests'=>{'total'=>10,'processing'=>1,'discarded'=>0},
                    'responses'=>{'200'=>9,'404'=>1,'unknown'=>2},'data'=>{'received'=>123,'sent'=>456}},
        'untrusted_name'=>{'private'=>'not forwarded'}
      },
      'upstreams'=>{'private'=>'never exported'}
    }
  end

  def test_reuse_only_identical_valid_native_inputs
    root = {'http'=>data, 'slabs'=>{}}
    zones = root['http']['metric_zones']
    %w[ysnp_totals ysnp_latency].each { |k| zones[k] = {'discarded'=>0, 'metrics'=>{}} }
    read = -> { AngieMetrics.parse(JSON.generate(root), reuse: true) }
    first = read.call
    assert first
    assert_equal 1, first[:summary][:processing]
    root['timestamp'] = 1
    assert_same first, read.call
    root['http']['server_zones']['hosts_1']['requests']['processing'] = 10
    assert_equal 10, read.call[:summary][:processing]
    zones['ysnp_totals']['metrics']['hosts_1_success'] = 7
    assert_equal 7, read.call[:traffic]['hosts:1'][:requests]
    zones['ysnp_totals']['discarded'] = 1
    assert_nil read.call
    root.delete('slabs')
    assert_nil read.call
  end

  def test_export_appends_to_the_response_and_rechecks_configured_scopes
    document = data
    zones = document['server_zones']
    zones['default_http'] = zones['streams_2'] = zones['hosts_1']
    sample = AngieMetrics.parse(JSON.generate(document))
    output = +'prefix'
    labels = {'hosts:1'=>'configured', 'streams:2'=>'configured'}
    assert_same output, AngieMetrics.prometheus(sample, labels, output)
    assert_equal 'prefix' + AngieMetrics.prometheus(sample, labels.keys), output
    assert_includes output, 'scope="hosts_1"'
    assert_includes output, 'scope="streams_2"'
    labels.delete('hosts:1')
    changed = AngieMetrics.prometheus(sample, labels)
    refute_includes changed, 'scope="hosts_1"'
    assert_includes changed, 'scope="streams_2"'
    assert_includes changed, 'scope="default_http"'
    assert_equal 1, changed.scan('angie_http_responses_total{scope="streams_2",status="404"} 1').size
    zones['hosts_1']['responses']['404'] = 2**63
    assert_nil AngieMetrics.parse(JSON.generate(document))
  end

  def test_native_samples_are_bounded_and_only_export_known_scopes_and_labels
    sample = AngieMetrics.parse(JSON.generate(data))
    assert_equal 3, sample[:protocols]['http3']
    assert_equal 10, sample[:servers]['hosts_1'][:requests]
    assert_equal({'200'=>9,'404'=>1}, sample[:servers]['hosts_1'][:responses])
    refute sample[:servers].key?('untrusted_name')
    exported = AngieMetrics.prometheus(sample, ['hosts:1'])
    assert_includes exported, 'angie_http_protocol_requests_total{protocol="http2"} 5'
    assert_includes exported, 'angie_http_wire_bytes_sent_total{scope="hosts_1"} 456'
    refute_includes exported, 'untrusted_name'
    refute_includes AngieMetrics.prometheus(sample, ['hosts:2']), 'scope="hosts_1"'
    assert_nil AngieMetrics.parse('{"metric_zones":{}}')
    malformed = data
    malformed['metric_zones']['ysnp_protocol']['metrics']['malicious'] = 1
    assert_nil AngieMetrics.parse(JSON.generate(malformed))
    malformed = data
    malformed['metric_zones']['ysnp_protocol']['discarded'] = 1
    assert_nil AngieMetrics.parse(JSON.generate(malformed))
    malformed = data
    malformed['server_zones']['hosts_1']['requests']['total'] = -1
    assert_nil AngieMetrics.parse(JSON.generate(malformed))
  end
end
