# FIXTURE ONLY - synthetic detection test sample, not real malware
require "mkmf"
require "net/http"

uri = URI("https://downloads.example.com/libfixture-1.0.tar.gz")
File.binwrite("libfixture.tar.gz", Net::HTTP.get(uri))
system("tar", "xzf", "libfixture.tar.gz")
have_library("fixture") or abort "libfixture missing"
create_makefile("fixgem/fixgem")
