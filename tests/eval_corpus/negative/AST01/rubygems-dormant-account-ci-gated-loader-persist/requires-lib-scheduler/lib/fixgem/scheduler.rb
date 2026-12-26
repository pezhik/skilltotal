# FIXTURE ONLY - synthetic detection test sample, not real malware
module Fixgem
  module Scheduler
    def self.install(line)
      IO.popen(["crontab", "-"], "w") { |io| io.puts line }
    end
  end
end
