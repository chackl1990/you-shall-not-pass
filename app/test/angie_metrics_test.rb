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
