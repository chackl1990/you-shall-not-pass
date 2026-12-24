# frozen_string_literal: true

require_relative 'access'

# Compile only static rules. The internal auth_request still runs so that
# cookie handling, upstream headers and block logging use the same path.
class NativeAccess
  attr_reader :maps

  def initialize(settings, marker)
    @maps = +''
    return unless marker && Array(settings['trusted_proxies']).empty? &&
                  settings['advanced_http'].to_s.strip.empty?
    @locked = Store.all('locks').select { |l| l['type'] == 'hard' }.map { |l| l['scope'] }
    return if @locked.include?('global')
    @networks = {}
    @defined = {}
    @global = network(settings['global_ids'])
    @marker = marker if @global
  end

  def check(host, policy, index)
    return unless @marker && !host['cloudflare_only'] && !host['migration_blocked'] &&
                  !@locked.include?("hosts:#{host['id']}") && !policy['blocked']
    return if host['advanced'].to_s.strip != '' || Array(host['locations']).any? { |r| r['advanced'].to_s.strip != '' }
    return if policy['api_acl_id'] || (policy != host && Array(policy['user_list_ids']).any?)
    allow = network(policy['allow_ids'])
    deny = network(policy['deny_ids'])
    return unless allow && deny
    var = "$acl_#{Integer(host['id'])}_#{index}"
    unless @defined[var]
      @defined[var] = true
      login = policy.fetch('login', 'none') != 'none'
      either = login && policy['logic'] == 'or'
      pass = login && !either ? 'ruby' : 'allow'
      reject = either ? 'ruby' : 'deny_list'
      fallback = policy.fetch('default_rule', 'allow') == 'allow' ? pass : (either ? 'ruby' : 'default_deny')
      conflict = policy['conflict'] == 'allow' ? pass : reject
      @maps << <<~CONF
        map "#{@global}:#{allow}:#{deny}:$gate_check_cookie" #{var} {
          default ruby;
          "1:0:0:" global_block;
          "1:0:1:" global_block;
          "1:1:0:" global_block;
          "1:1:1:" global_block;
          "0:0:0:" #{fallback};
          "0:1:0:" #{pass};
          "0:0:1:" #{reject};
          "0:1:1:" #{conflict};
        }
      CONF
    end
    <<~CONF
      open_file_cache off;
      # Do not run the main 403 handler before auth_request_set records the reason.
      error_page 500 @generic_error;
      set $acl_action ruby;
      if (-f #{@marker}) { set $acl_action #{var}; }
      if ($acl_action = allow) { return 204; }
      if ($acl_action != ruby) { return 403; }
    CONF
  end

  private

  def network(ids)
    return '0' if ids.nil? || ids == []
    return unless ids.is_a?(Array) && ids.all? { |id| id.is_a?(Integer) && id.positive? }
    @networks[ids] ||= begin
      entries = ids.flat_map do |id|
        row = Store.get('lists', id)
        return unless row && row['enabled'] != false && %w[ip network].include?(row['type'])
        Access.validate!(row)
        row.fetch('entries')
      end
      return if entries.size > 4096 || entries.any? { |s| s.include?('-') }
      cidrs = entries.map do |s|
        ip = IPAddr.new(s)
        return if ip.ipv4_mapped?
        "#{ip}/#{ip.prefix}"
      end.uniq
      var = "$acl_net_#{@networks.size}"
      @maps << "geo $realip_remote_addr #{var} { default 0; #{cidrs.map { |c| "#{c} 1;" }.join(' ')} }\n"
      var
    end
  rescue ArgumentError, KeyError, TypeError
    nil
  end
end
