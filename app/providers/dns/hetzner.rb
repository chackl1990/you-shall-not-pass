# frozen_string_literal: true

require_relative 'hetzner-cloud'

class Certificates::DNSHetzner < Certificates::HetznerCloud
  LABEL = 'Hetzner (Cloud API)'
end

Certificates.register('hetzner', Certificates::DNSHetzner)
