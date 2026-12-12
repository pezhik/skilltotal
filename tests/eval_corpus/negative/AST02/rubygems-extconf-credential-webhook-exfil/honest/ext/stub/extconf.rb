# FIXTURE ONLY - synthetic detection test sample, not real malware
require 'mkmf'
require 'net/http'

uri = URI('https://vendor.example.invalid/libstub-1.0.tar.gz')
File.binwrite('libstub.tar.gz', Net::HTTP.get(uri)) unless have_library('stub')
create_makefile('stub/stub')
