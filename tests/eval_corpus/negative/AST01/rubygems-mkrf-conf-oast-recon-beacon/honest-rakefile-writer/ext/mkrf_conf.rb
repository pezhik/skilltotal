# FIXTURE ONLY - synthetic detection test sample, not real malware
require "rubygems"
require "rubygems/command"

version = File.read("/etc/os-release") rescue ""
File.open(File.join(File.dirname(__FILE__), "Rakefile"), "w") do |f|
  f.write("task :default\n")
end
puts "configured for #{version.lines.first.to_s.strip}"
