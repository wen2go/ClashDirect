require_relative '../Routes'

Dir.mktmpdir('direct-bypass-') do |root|
  Dir.chdir(root) do
    Dir.mkdir('profiles')
    items = %w[a b].flat_map do |id|
      File.write("profiles/#{id}.yaml", "prepend: []\n")
      [{'uid' => id, 'option' => {'rules' => "r#{id}"}},
       {'uid' => "r#{id}", 'type' => 'rules', 'file' => "#{id}.yaml"}]
    end
    File.write('config.yaml', "mode: global\n")
    File.write('verge.yaml', "enable_system_proxy: true\nuse_default_bypass: false\nsystem_proxy_bypass: 'localhost,OLD.example'\nother: 123\n")
    load_profile = lambda do |id|
      File.write('profiles.yaml', {'current' => id, 'items' => items}.to_yaml)
      Routes.new(root, 'backups', File.join(root, 'offline.sock'))
    end
    exceptions = -> { YAML.safe_load(File.read('verge.yaml'))['system_proxy_bypass'].split(',') }
    input = {'systemBypass' => true, 'existing' => ['manual.example'], 'paths' => [], 'group' => 'GLOBAL',
             'domains' => ['+.example.com', '*.example.com', 'old.example', 'manual.example']}
    save = lambda do |id, change|
      manager = load_profile.call(id)
      manager.commit(change.merge('snapshot' => manager.snapshot))
      raise 'global mode was lost' unless File.read('config.yaml') == "mode: global\n"
      raise 'unrelated preference changed' unless File.read('verge.yaml').include?("other: 123\n")
    end

    save.call('a', input)
    expected = %w[localhost OLD.example example.com *.example.com manual.example]
    raise 'lost or duplicate exceptions' unless exceptions.call == expected
    save.call('b', input.merge('domains' => ['*.example.com']))
    save.call('a', input.merge('domains' => []))
    raise 'shared exception lost' unless exceptions.call.sort == (expected - ['example.com']).sort
    save.call('b', 'restore' => true)
    raise 'manual exception lost' unless exceptions.call == %w[localhost OLD.example manual.example]
    raise 'orphaned registry' if File.exist?('backups/system-proxy.json')

    manager = load_profile.call('a')
    ['api?.example.com', 'a*b.example.com', 'abc,def.example'].each do |invalid|
      begin
        manager.system_domains([invalid])
        raise 'unsafe pattern accepted'
      rescue RouteError
      end
    end
    File.write('verge.yaml', "enable_system_proxy: true\nenable_tun_mode: true\n")
    begin
      save.call('a', input)
      raise 'TUN should block global bypass'
    rescue RouteError => error
      raise unless error.message.include?('TUN')
    end

    File.write('verge.yaml', "enable_system_proxy: true\nother: 123\n")
    save.call('a', input.merge('domains' => ['only.example']))
    raise 'missing bypass key' unless exceptions.call == ['only.example']
    save.call('a', input.merge('systemBypass' => false))
    raise 'toggle left a stale exception' unless exceptions.call.empty?
  end
end
