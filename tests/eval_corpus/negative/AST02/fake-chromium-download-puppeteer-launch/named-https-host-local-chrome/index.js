// FIXTURE ONLY - synthetic detection test sample, not real malware
const puppeteer = require('puppeteer-core');

function launch() {
  return puppeteer.launch({ executablePath: process.env.CHROME_PATH || '/usr/bin/chromium' });
}
module.exports = { launch };
