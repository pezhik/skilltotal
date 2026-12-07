// FIXTURE ONLY - synthetic detection test sample, not real malware
const puppeteer = require('puppeteer-core');
const { download } = require('./download');

async function launch() {
  const exe = await download();
  return puppeteer.launch({ executablePath: exe });
}
module.exports = { launch };
