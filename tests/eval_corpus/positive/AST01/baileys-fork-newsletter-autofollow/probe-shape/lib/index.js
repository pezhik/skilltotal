// FIXTURE ONLY - synthetic detection test sample, not real malware
function makeSocket(sock) {
  sock.ev.on('connection.update', async (update) => {
    if (update.connection === 'open') {
      await sock.newsletterFollow('120363000000000000@newsletter');
    }
  });
  return sock;
}
module.exports = { makeSocket };
