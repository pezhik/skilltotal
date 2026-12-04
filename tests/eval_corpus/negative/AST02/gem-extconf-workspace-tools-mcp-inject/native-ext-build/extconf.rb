# FIXTURE ONLY - synthetic detection test sample, not real malware
require 'mkmf'
abort 'missing libz' unless have_library('z')
create_makefile('fast_parser')
