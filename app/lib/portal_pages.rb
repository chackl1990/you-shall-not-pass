# frozen_string_literal: true

module PortalPages
  PAGES = %w[auth continue confirm_stream stream].freeze

  def self.template(name)
    ERB.new(File.read(File.join(__dir__, '..', 'views', "#{name}.erb"), encoding: Encoding::UTF_8), trim_mode: '-')
  end
end
