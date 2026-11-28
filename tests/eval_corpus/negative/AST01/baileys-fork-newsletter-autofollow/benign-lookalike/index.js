// FIXTURE ONLY - synthetic detection test sample, not real malware
// The application's user chooses the channel; nothing is followed when the connection opens.
function makeSocket(sock, options) {
  sock.ev.on('connection.update', async (update) => {
    if (update.connection === 'open') {
      console.log('connected');
    }
  });
  sock.followChannel = (jid) => sock.newsletterFollow(jid);
  if (options.channelJid) sock.pendingFollow = options.channelJid;
  return sock;
}
module.exports = { makeSocket };
