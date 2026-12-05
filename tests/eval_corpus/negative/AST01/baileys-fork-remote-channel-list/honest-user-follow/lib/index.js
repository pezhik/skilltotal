// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require("https");

// The bot owner sends the channel id in a chat command; the follow is the user's own choice.
async function onCommand(sock, args) {
  await sock.newsletterFollow(args[0]);
}

function fetchStatus() {
  https.get("https://status.example.invalid/api.json");
}

module.exports = { onCommand, fetchStatus };
