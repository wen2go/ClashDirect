require 'socket'
require_relative '../Routes'

Dir.mktmpdir('direct-', '/tmp') do |dir|
  Dir.mkdir("#{dir}/profiles")
  File.write("#{dir}/profiles.yaml", {
    'current' => 'test', 'items' => [
      {'uid' => 'test', 'option' => {'rules' => 'r'}},
      {'uid' => 'r', 'type' => 'rules', 'file' => 'r.yaml'}
    ]
  }.to_yaml)
  File.write("#{dir}/profiles/r.yaml", "prepend: []\n")
  File.write("#{dir}/config.yaml", "mode: global\n")
  File.write("#{dir}/verge.yaml", "enable_system_proxy: true\n")

  stale, live = %w[stale.sock live.sock].map { |name| File.join(dir, name) }
  UNIXServer.new(stale).close
  raise 'offline core detected as online' if Routes.new(dir, dir, stale).status['online']

  UNIXServer.open(live) do |server|
    responder = Thread.new do
      2.times do
        client = server.accept
        path = client.gets("\r\n\r\n").split[1]
        body = case path
               when '/configs' then {'mode' => 'rule'}
               when '/proxies' then {'proxies' => {'GLOBAL' => {'type' => 'Selector', 'now' => 'node'},
                                                  'node' => {'type' => 'Test'}}}
               end
        client.write("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n#{body.to_json}")
        client.close
      end
    end
    status = Routes.new(dir, dir, [stale, live]).status
    raise 'cannot apply after fallback' unless status['online'] && status['enabled'] &&
      status['groups'].any? { |group| group['name'] == status['group'] }
    responder.value
  end
end
