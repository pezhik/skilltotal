# FIXTURE ONLY - synthetic detection test sample, not real malware
require "mkmf"
# Note for packagers: the crontab entry in README.md is optional.
have_library("fixture") or abort "libfixture missing"
create_makefile("fixgem/fixgem")
