# frozen_string_literal: true

class Certificates::DNSPlesk < Certificates::PanelDNS
  LABEL = 'Plesk XML API'
  FIELDS = %w[zone username password site_id].freeze
  SLUG = 'plesk'

  private

  def change(name, value, id)
    operation = id ? 'del_rec' : 'add_rec'
    fields = if id
               "<filter><id>#{Integer(id)}</id></filter>"
             else
               "<site-id>#{Integer(c(:site_id))}</site-id><type>TXT</type><host>#{relative_name(name)}</host><value>#{value}</value>"
             end
    xml = "<packet><dns><#{operation}>#{fields}</#{operation}></dns></packet>"
    r = api(:post, '/enterprise/control/agent.php', nil, {'HTTP_AUTH_LOGIN'=>c(:username),'HTTP_AUTH_PASSWD'=>c(:password)},
            wire: xml, media: 'text/xml', raw: true)
    check(r.include?("<#{operation}>") && r.include?('<status>ok</status>') && !r.include?('<errcode>'))
    record_id(r[%r{<id>([0-9]+)</id>},1]) unless id
  end
end

Certificates.register('plesk', Certificates::DNSPlesk)
