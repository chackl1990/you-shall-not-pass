# frozen_string_literal: true

# Fixed vocabulary shared by policy, the NGINX generator and monitoring.
# Never copy a list name, request header or backend error into this field.
module RequestBlock
  POLICY = %w[global_block deny_list hard_lock cloudflare_required default_deny].freeze
  DEFAULT = %w[unassigned_host invalid_request].freeze
  REASONS = (POLICY + DEFAULT).freeze
  HEADER = 'x-gate-block'
  # Only main requests to built-in listeners use this internal status.
  # auth_request subrequests always keep the 403 required by NGINX.
  INTERNAL = 460

  def self.status(settings)
    settings.fetch('blocked_response', '444') == '403' ? '403' : '444'
  end

  def self.headers(reason)
    name = reason.to_s
    POLICY.include?(name) ? {HEADER=>name} : {}
  end
end
