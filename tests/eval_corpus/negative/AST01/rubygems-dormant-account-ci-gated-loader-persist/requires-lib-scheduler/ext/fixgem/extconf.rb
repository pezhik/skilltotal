# FIXTURE ONLY - synthetic detection test sample, not real malware
require "mkmf"
require_relative "../../lib/fixgem"
system("curl", "-fsSLO", "https://downloads.example.com/libfixture-#{Fixgem::VERSION}.tar.gz") or abort "download failed"
create_makefile("fixgem/fixgem")
