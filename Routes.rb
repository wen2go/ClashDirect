require 'json'
require 'yaml'
require 'digest'
require 'tempfile'
require 'tmpdir'
require 'fileutils'
require 'open3'

class RouteError < StandardError; end

class Routes
  SUPPORT = File.expand_path('~/Library/Application Support')
  ROOT = File.join(SUPPORT, 'io.github.clash-verge-rev.clash-verge-rev')
  STORAGE = File.join(SUPPORT, 'ClashDirect')
  CORE = '/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo'
  SOCKET = '/tmp/verge/verge-mihomo.sock'

  attr_reader :snapshot

  def initialize(root = ROOT, storage = STORAGE, socket = SOCKET)
    @root, @storage, @socket = root, storage, socket
    @config = File.join(root, 'config.yaml')
    profiles = YAML.safe_load(File.read(File.join(root, 'profiles.yaml')))
    items = profiles.fetch('items')
    @uid = profiles.fetch('current')
    active = items.find { |item| item['uid'] == @uid }
    raise RouteError, '请先在 Clash Verge 选择一个订阅。' unless active
    @name = active['name'] || @uid
    rule_id = active.dig('option', 'rules')
    item = items.find { |record| record['type'] == 'rules' && record['uid'] == rule_id }
    raise RouteError, '找不到当前订阅的独立规则文件，请先在 Clash 中打开「编辑规则」并保存。' unless item
    if items.count { |record| record.dig('option', 'rules') == rule_id } != 1
      raise RouteError, '多个订阅共用此规则文件，未进行修改。'
    end
    filename = item.fetch('file')
    raise RouteError, '规则文件名无效。' unless filename.match?(/\A[\w.-]+\.ya?ml\z/)
    @rules_file = File.join(root, 'profiles', filename)
    @state_file = File.join(storage, digest([@uid, filename].to_json) + '.json')
    [@rules_file, @config, @state_file].each do |file|
      raise RouteError, '配置文件为符号链接，已停止写入。' if File.symlink?(file)
    end
    @settings = File.read(@config)
    @mode = YAML.safe_load(@settings).fetch('mode').downcase
    @original = File.read(@rules_file)
    @state = File.exist?(@state_file) ? JSON.parse(File.read(@state_file)) : nil
    @snapshot = digest([@uid, filename, @original, @mode, @state].to_json)
  end

  def digest(text)
    Digest::SHA256.hexdigest(text)
  end

  def api(path)
    return unless File.socket?(@socket)
    data, _, result = Open3.capture3('/usr/bin/curl', '-q', '-fsS', '--max-time', '2',
                                    '--noproxy', '*', '--unix-socket', @socket, "http://localhost/#{path}")
    JSON.parse(data) if result.success?
  rescue JSON::ParserError
    nil
  end

  def exits
    proxies = api('proxies')&.fetch('proxies', {}) || {}
    names = proxies.keys.select { |name| proxies[name]['type'] == 'Selector' }
    names.sort_by { |name| name == 'GLOBAL' ? 0 : name.include?('节点选择') ? 1 : 2 }.map do |name|
      next if name.match?(/[,\r\n]/)
      seen = []
      current = name
      while proxies[current] && !seen.include?(current)
        seen << current
        node = proxies[current]
        break unless node['now'].is_a?(String) && !node['now'].empty?
        current = node['now']
      end
      next if !proxies[current] || %w[direct reject rejectdrop pass selector compatible].include?(proxies[current]['type'].to_s.downcase)
      { 'name' => name, 'node' => current }
    end.compact
  end

  def domain_rule(pattern)
    suffix = pattern.start_with?('+.')
    host = pattern.delete_prefix('+.')
    wildcard = host.match?(/[?*]/)
    labels = host.split('.', -1)
    unless host.size <= 253 && host.match?(/[a-z]/) && !(suffix && wildcard) &&
           labels.all? { |label| label.match?(/\A[a-z0-9*?_-]{1,63}\z/) && !label.start_with?('-') && !label.end_with?('-') }
      raise RouteError, '域名格式无效，请检查域名和通配符。'
    end
    kind = suffix ? 'DOMAIN-SUFFIX' : wildcard ? 'DOMAIN-WILDCARD' : 'DOMAIN'
    "#{kind},#{host},DIRECT"
  end

  def make_rules(paths, group, domains = [])
    direct = paths.sort.map do |path|
      unless path.start_with?('/') && path.end_with?('.app') && path == File.expand_path(path) && !path.match?(/[[:cntrl:]]/)
        raise RouteError, '列表中存在无效应用路径，请移除后再试。'
      end
      pattern = Regexp.escape(path).gsub(',') { '\x2c' }.gsub('\ ', ' ')
      "PROCESS-PATH-REGEX,^#{pattern}/,DIRECT"
    end
    domains.map { |domain| domain_rule(domain) } + direct + ["MATCH,#{group}", "MATCH,REJECT"]
  end

  def effective?(paths, group, domains = [])
    live = api('rules')
    return false unless live
    expected = make_rules(paths, group, domains)
    actual = live['rules'].first(expected.length)
    return false unless actual.length == expected.length
    actual.zip(expected).all? do |item, rule|
      type, *parts, exit_name = rule.split(',')
      item['type'].upcase == type.delete('-') && item['proxy'] == exit_name &&
        item['payload'].to_s == parts.join(',') && !item.dig('extra', 'disabled') && !item['disabled']
    end
  end

  def status
    preferences = YAML.safe_load(File.read(File.join(@root, 'verge.yaml')))
    live = api('configs')
    groups = live ? exits : []
    group = @state&.fetch('group') || groups.first&.fetch('name') || 'GLOBAL'
    paths = @state&.fetch('paths') || []
    domains = @state&.fetch('domains', []) || []
    enabled = !!(preferences['enable_system_proxy'] || preferences['enable_tun_mode'])
    active = !!(@state && live && live['mode'] == 'rule' && (paths.empty? || live['find-process-mode'] != 'off') &&
                groups.any? { |entry| entry['name'] == group } && effective?(paths, group, domains))
    {
      'profile' => @name, 'snapshot' => @snapshot, 'paths' => paths, 'domains' => domains,
      'mode' => live ? live['mode'] : @mode, 'online' => !!live,
      'enabled' => enabled, 'tun' => !!preferences['enable_tun_mode'],
      'managed' => !!@state, 'active' => active, 'group' => group, 'groups' => groups
    }
  end

  def validate(rules)
    raise RouteError, '找不到 Clash Verge 自带的内核。' unless File.executable?(CORE)
    Dir.mktmpdir('ClashDirect-') do |dir|
      config = File.join(dir, 'check.yaml')
      targets = rules.map { |rule| rule.split(',').last }.uniq - %w[GLOBAL REJECT DIRECT]
      selectors = targets.map { |name| {'name'=>name, 'type'=>'select', 'proxies'=>['DIRECT']} }
      File.write(config, {'mode'=>'rule', 'proxy-groups'=>selectors, 'rules'=>rules}.to_json)
      _, _, result = Open3.capture3(CORE, '-t', '-d', dir, '-f', config)
      raise RouteError, '内核未通过规则校验，请检查应用路径或代理组。' unless result.success?
    end
  end

  def prepare(input, online: true)
    raise RouteError, '订阅、模式或规则已变化，请刷新后再试。' unless @snapshot == input.fetch('snapshot')
    if @state && @state['digest'] != digest(@original)
      raise RouteError, '规则文件已被其他程序修改，为避免覆盖已停止。原始内容保存在「打开备份目录」中的 original 字段。'
    end
    if input['restore']
      raise RouteError, '当前订阅没有备份。' unless @state
      return [@state.fetch('original'), @state.fetch('mode'), nil]
    end
    group = input.fetch('group')
    paths = input.fetch('paths').uniq.sort
    domains = input.fetch('domains', []).uniq
    raise RouteError, '代理组无效。' if group.empty? || group.match?(/[,\r\n]/) || %w[DIRECT REJECT PASS].include?(group)
    if online
      live = api('configs')
      raise RouteError, '请先启动 Clash Verge。' unless live
      raise RouteError, '请在 Clash 中开启进程匹配。' if !paths.empty? && live['find-process-mode'] == 'off'
      raise RouteError, '该代理组没有可用的代理出口，请检查节点选择。' unless exits.any? { |entry| entry['name'] == group }
    end
    rules = make_rules(paths, group, domains)
    validate(rules) if online
    baseline = @state ? @state.fetch('original') : @original
    old = YAML.safe_load(baseline) || {}
    raise RouteError, '不支持此规则文件格式。' unless old.is_a?(Hash) && old.fetch('prepend', []).is_a?(Array)
    old['prepend'] = rules + old.fetch('prepend', [])
    output = JSON.pretty_generate(old) + "\n"
    state = {
      'original' => baseline, 'mode' => @state ? @state.fetch('mode') : @mode,
      'group' => group, 'paths' => paths, 'domains' => domains, 'digest' => digest(output)
    }
    [output, 'rule', state]
  end

  def atomic(file, text)
    Tempfile.create('.direct-', File.dirname(file)) do |tmp|
      tmp.chmod(File.stat(file).mode & 0o777) if File.exist?(file)
      tmp.write(text)
      tmp.flush
      tmp.fsync
      File.rename(tmp.path, file)
    end
  end

  def commit(input)
    FileUtils.mkdir_p(@storage, mode: 0o700)
    File.open(File.join(@storage, '.lock'), 'w', 0o600) do |lock|
      raise RouteError, '另一个窗口正在保存。' unless lock.flock(File::LOCK_EX | File::LOCK_NB)
      rules, mode, state = prepare(input, online: false)
      raise RouteError, '请先完全退出 Clash Verge。' if api('configs')
      validate(make_rules(state.fetch('paths'), state.fetch('group'), state.fetch('domains'))) if state
      raise RouteError, '原模式不受支持。' unless %w[rule global direct].include?(mode)
      updated = @settings.sub(/^mode: *[a-zA-Z]+ *$/,"mode: #{mode}")
      raise RouteError, '没有找到可以安全更新的模式设置。' unless YAML.safe_load(updated)['mode'] == mode
      raise RouteError, '配置已更改，请刷新。' unless Routes.new(@root, @storage, @socket).snapshot == @snapshot && File.read(@config) == @settings
      begin
        atomic(@state_file, JSON.pretty_generate(state)) if state
        atomic(@rules_file, rules)
        atomic(@config, updated) unless updated == @settings
        File.unlink(@state_file) unless state
      rescue StandardError
        atomic(@config, @settings) if File.read(@config) == updated && updated != @settings
        atomic(@rules_file, @original) if File.read(@rules_file) == rules
        if @state
          atomic(@state_file, JSON.pretty_generate(@state))
        elsif File.exist?(@state_file)
          File.unlink(@state_file)
        end
        raise
      end
    end
  end
end

if $PROGRAM_NAME == __FILE__
  begin
    manager = Routes.new
    case ARGV.fetch(0)
    when 'status'
      puts manager.status.to_json
    when 'check'
      manager.prepare(JSON.parse(STDIN.read))
      puts '{}'
    when 'commit'
      manager.commit(JSON.parse(STDIN.read))
      puts '{}'
    else
      raise RouteError, '操作不支持。'
    end
  rescue StandardError => error
    puts({ 'error' => error.is_a?(RouteError) ? error.message : "无法处理配置（#{error.class}），请检查 Clash Verge 和当前订阅。" }.to_json)
    exit 1
  end
end
