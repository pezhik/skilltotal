# FIXTURE ONLY - synthetic detection test sample, not real malware
require "net/http"

module Tool
  def self.fetch(url)
    Net::HTTP.get(URI(url))
  end
end
