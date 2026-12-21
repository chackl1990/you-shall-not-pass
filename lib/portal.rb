# frozen_string_literal: true

require 'erb'

# This file and the four form templates are the only application code compiled
# by the child. No Rack request, database, config, cookies or actual values.
class Portal
  PAGES = %w[auth continue confirm_stream stream].freeze
  STAGES = %w[login verify change changed account basic recovery].freeze
  PAGES.each do |name|
    template = ERB.new(File.read(File.join(__dir__, '..', 'views', "#{name}.erb")), trim_mode: '-')
    template.def_method(self, "render_#{name}")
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
                 'tcp'=>flags.include?('c'), 'udp'=>flags.include?('u')}
    @auth_title = '@@title@@'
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
  def h(value) = ERB::Util.html_escape(value.to_s)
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
