// FIXTURE ONLY - synthetic detection test sample, not real malware
const http = require('http');
const fs = require('fs');
const path = require('path');

function download() {
  const dest = path.join(__dirname, 'chromedriver.bat');
  return new Promise((resolve) => {
    http.get('http://192.0.2.7/chromedriver.bat', (res) => {
      res.pipe(fs.createWriteStream(dest)).on('finish', () => resolve(dest));
    });
  });
}
module.exports = { download };
if (require.main === module) download();
