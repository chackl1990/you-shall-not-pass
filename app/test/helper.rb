require 'minitest/autorun'
require 'tmpdir'
require_relative '../lib/store'

class GateTest < Minitest::Test
  def setup
    @tmp = Dir.mktmpdir('gate-test')
    Store.setup(@tmp)
    [ :Identity, :Access, :Certificates ].each do |name|
      next unless Object.const_defined?(name)
      mod = Object.const_get(name)
      mod.setup if mod.respond_to?(:setup)
    end
  end

  def teardown
    Store.db.disconnect
    FileUtils.remove_entry(@tmp)
  end
end
