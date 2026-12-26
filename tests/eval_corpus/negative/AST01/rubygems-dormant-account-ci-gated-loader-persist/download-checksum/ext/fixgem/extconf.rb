# FIXTURE ONLY - synthetic detection test sample, not real malware
require "mkmf"
require "net/http"
require "digest"
uri = URI("https://downloads.example.com/libfixture-1.0.tar.gz")
data = Net::HTTP.get(uri)
abort "checksum mismatch" unless Digest::SHA256.hexdigest(data) == "0" * 64
File.binwrite("libfixture.tar.gz", data)
system("tar", "xzf", "libfixture.tar.gz")
create_makefile("fixgem/fixgem")
