# frozen_string_literal: true

require_relative 'migration'
require_relative 'management'

module ImportReview
  extend self

  def apply_default(id, user)
    raise Management::Forbidden unless user['admin']
    report = Store.get('imports',id)
    choice = report && report['default_site']
    raise ArgumentError, 'Unsupported default site' unless %w[404 444 welcome].include?(choice)
    Management.save('settings', {'id'=>1,'default_site'=>choice},user)
  end

  # Only stage assignments. Enabled services, manual replacements, incomplete
  # chains and unrelated snapshots are never modified by a batch selection.
  def assign(plan_id, certificate_id, user)
    raise Management::Forbidden unless user['admin']
    Store.db.transaction(mode: :immediate) do
      plan = Store.get('certificate_plans',plan_id)
      cert = Store.get('certificates',certificate_id)
      raise ArgumentError, 'Select an issued certificate and source plan' unless plan && cert && cert['status']=='ready'
      raise ArgumentError, 'Staging certificates cannot replace a production certificate.' if cert['staging']
      assigned = 0
      %w[hosts streams].each do |kind|
        Store.all(kind).each do |service|
          next unless service['certificate_plan_id'] == plan['id'] && service['npm_snapshot'] == plan['source']
          next if service['enabled'] || service['certificate_id']
          next unless Management.suitable_certificate?(service, cert['id'])
          # A TCP stream without an authorization domain has no SNI name to check.
          unless service['domains'] || !service['auth_domain'].to_s.empty?
            next if plan['domains'].empty? || !plan['domains'].all? { |name| Certificates.covers?(cert['id'], name) }
          end
          service['certificate_id'] = cert['id']
          service['migration_blocked'] = !Array(service['npm_review_reasons']).empty?
          Store.save(kind, service)
          Management.audit(user, 'Assigned import certificate', "#{kind}:#{service['id']}")
          assigned += 1
        end
      end
      raise ArgumentError, 'No unassigned, disabled services match this certificate.' if assigned.zero?
      assigned
    end
  end
end
