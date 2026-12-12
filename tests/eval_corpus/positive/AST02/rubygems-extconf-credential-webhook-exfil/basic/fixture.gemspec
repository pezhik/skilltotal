# FIXTURE ONLY - synthetic detection test sample, not real malware
Gem::Specification.new do |s|
  s.name = 'fixture-gem'
  s.version = '0.1.0'
  s.summary = 'fixture'
  s.authors = ['x']
  s.files = ['lib/fixture_gem.rb', 'ext/stub/extconf.rb']
  s.extensions = ['ext/stub/extconf.rb']
end
