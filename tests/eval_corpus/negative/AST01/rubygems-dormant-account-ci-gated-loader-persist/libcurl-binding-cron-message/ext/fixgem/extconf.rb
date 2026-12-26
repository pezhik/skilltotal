# FIXTURE ONLY - synthetic detection test sample, not real malware
require "mkmf"
dir_config("curl")
abort "libcurl missing" unless have_header("curl/curl.h")
puts "Tip: add `fixgem refresh` to your crontab to keep the cache warm."
create_makefile("fixgem/fixgem")
