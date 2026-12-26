# frozen_string_literal: true

require_relative 'portal_pages'

# Render fixed templates with opaque placeholders. PublicPortal escapes
# dynamic values once, after receiving the policy decision.
class Portal
  include PortalPages
  STAGES = %w[login verify change changed account basic recovery].freeze
  if File.file?(File.join(__dir__, 'portal_templates.rb'))
    require_relative 'portal_templates'
  else
    # Unbuilt source checkout.
    require 'erb'
    PAGES.each { |name| PortalPages.template(name).def_method(self, "render_#{name}") }
  end

  def initialize(page, stage, flags)
    raise ArgumentError unless PAGES.include?(page)
    @page = page
    raise ArgumentError unless page == 'auth' ? STAGES.include?(stage) : stage == '-'
    @stage = stage.to_sym
    @scope = flags.include?('s') ? 'streams:' : 'hosts:'
    @basic = flags.include?('b')
    @local = flags.include?('l')
    @user = {'username'=>'@@username@@', 'totp_secret'=>flags.include?('t') ? 'enabled' : ''}
    @resource = {'login'=>flags.include?('o') ? 'totp' : 'gui', 'name'=>'@@name@@',
                 'incoming_port'=>'@@port@@', 'timeout'=>'@@timeout@@',
                 'tcp'=>flags.include?('c'), 'udp'=>flags.include?('u'),
                 'connection_mode'=>flags.include?('r') ? 'restricted' : 'unrestricted'}
    @auth_title = '@@title@@'
    @form_token = '@@form@@'
    @retry_after = '@@delay@@' if flags.include?('d')
    @auth_error = '@@error@@' if flags.include?('e')
    @qr = '@@qr@@' if flags.include?('q')
    @ip = '@@ip@@'
    @secret = '@@secret@@'
    @continue_path = '@@continue@@'
    @recovery = ['@@codes@@']
  end

  def current_user = @user
  def local_password?(_) = @local
  def basic_host? = @basic
  # Templates receive fixed placeholders only. PublicPortal escapes values.
  def h(value) = value.to_s
  def csrf_field = '<input type="hidden" name="_csrf" value="@@csrf@@">'

  def html
    <<~HTML
      <!doctype html>
      <html lang="en" data-bs-theme="light"><head>
      <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
      <title>Access</title>
      <link rel="stylesheet" href="/_gate/form.css">
      <script src="/_gate/auth.js" defer></script>
      <script src="/_gate/form.js" defer></script>
      </head><body>#{public_send("render_#{@page}")}</body></html>
    HTML
  end
end
