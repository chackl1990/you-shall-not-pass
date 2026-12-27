# frozen_string_literal: true

require 'ipaddr'
require 'openssl'
require 'timeout'

# Identity verifies membership before invoking this synchronous password check.
# A bind is never used to discover, create or provision a proxy user.
module Directory
  extend self
  HOST_LABEL = /\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/i
  NAME = /\A[A-Za-z0-9._@+-]{1,128}\z/

  def host?(host)
    return false unless host.is_a?(String) && host.bytesize.between?(1, 253)
    return host.split('.', -1).all? { |part| HOST_LABEL.match?(part) } unless host.include?(':')
    host.match?(/\A[a-fA-F0-9:.]+\z/) && IPAddr.new(host).ipv6?
  rescue IPAddr::Error
    false
  end

  def validate!(list)
    raise ArgumentError, 'Expected LDAP list' unless list.is_a?(Hash) && list['type'] == 'ldap'
    host = list['ldap_host']
    raise ArgumentError, 'Enter a plain LDAP host name or IP address' unless host?(host)
    port = list.fetch('ldap_port', 636).to_s
    raise ArgumentError, 'Invalid LDAPS port' unless port.match?(/\A[0-9]{1,5}\z/) && port.to_i.between?(1, 65_535)
    template = list['ldap_dn']
    unless template.is_a?(String) && template.bytesize <= 1024 &&
           template.match?(/\A[a-z][a-z0-9-]*=\{username\}(?:,[^{}\x00-\x1f\x7f]+)?\z/i)
      raise ArgumentError, 'Use a bind DN such as uid={username},ou=People,dc=example,dc=org'
    end
    validate_dn(template)
    list
  end

  def validate_dn(template)
    require 'net/ldap'
    require 'net/ldap/dn'
    parts = Net::LDAP::DN.new(template).to_a
    raise ArgumentError, 'Missing LDAP attribute' if parts.any?(&:empty?)
  rescue Net::LDAP::InvalidDNError
    raise ArgumentError, 'Invalid LDAP bind DN'
  end

  def trust
    OpenSSL::X509::Store.new.tap(&:set_default_paths)
  end

  def valid?(list, username, password)
    return false unless username.is_a?(String) && NAME.match?(username)
    # Empty simple-bind credentials can result in an unauthenticated bind.
    return false unless password.is_a?(String) && password.bytesize.between?(1, 512) && !password.include?("\0")
    validate!(list)
    return false if list['enabled'] == false
    dn = list.fetch('ldap_dn').sub('{username}') { Net::LDAP::DN.escape(username) }
    tls = { verify_mode: OpenSSL::SSL::VERIFY_PEER, verify_hostname: true,
            min_version: OpenSSL::SSL::TLS1_2_VERSION, cert_store: trust }
    ldap = Net::LDAP.new(host: list.fetch('ldap_host'), port: list.fetch('ldap_port', 636).to_i,
                         connect_timeout: 3, encryption: {method: :simple_tls, tls_options: tls},
                         auth: {method: :simple, username: dn, password: password})
    Timeout.timeout(5) { ldap.bind == true }
  rescue StandardError
    # Never surface LDAP errors, bind DNs or credentials to clients or logs.
    false
  end
end
