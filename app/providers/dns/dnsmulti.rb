# frozen_string_literal: true

class Certificates::DNSMulti < Certificates::DNSProvider
  LABEL = 'DNS multi (native zone routing)'
  FIELDS = %w[routes_json].freeze

  def initialize(credentials)
    super
    routes = JSON.parse(credentials.fetch('routes_json'))
    raise ArgumentError unless routes.is_a?(Hash) && routes.size.between?(1,90)
    @routes = routes.map do |zone, config|
      raise ArgumentError unless Certificates::NAME.match?(zone) && !zone.include?('*') && config.is_a?(Hash)
      klass = Certificates.send(:registry)[config['provider']]
      raise ArgumentError if !klass || klass == self.class || !config['credentials'].is_a?(Hash)
      [zone, klass.new(config['credentials'].merge('zone'=>zone))]
    end.sort_by { |zone,_| -zone.length }
  rescue JSON::ParserError, ArgumentError
    raise ArgumentError, 'Invalid DNS multi zone routing configuration'
  end

  def create_txt(name, value)
    raise Certificates::OrderError if @active
    provider = @routes.find { |zone,_| name.end_with?(".#{zone}") }&.last
    raise ArgumentError, 'No matching DNS zone' unless provider
    receipt = provider.create_txt(name,value)
    @active = [SecureRandom.hex(16), provider, receipt]
    @active.first
  end

  def delete_txt(receipt)
    raise Certificates::OrderError unless @active && @active.first == receipt
    result = @active[1].delete_txt(@active.last)
    @active = nil
    result
  end
end

Certificates.register('dnsmulti', Certificates::DNSMulti)
