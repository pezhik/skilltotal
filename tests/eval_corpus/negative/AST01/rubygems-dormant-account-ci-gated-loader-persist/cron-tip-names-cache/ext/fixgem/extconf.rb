# FIXTURE ONLY - synthetic detection test sample, not real malware
require 'mkmf'
require 'open-uri'
cache = File.join(Dir.home, '.cache', 'fixture')
File.write(cache, URI.open('https://downloads.example.com/libfixture.tar.gz').read)
puts "Tip: clean #{cache} from crontab weekly"
create_makefile('fixgem')
