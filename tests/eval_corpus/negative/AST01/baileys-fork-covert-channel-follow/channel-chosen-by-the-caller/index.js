// FIXTURE ONLY - synthetic detection test sample, not real malware
const decodeKey = (text) => Buffer.from(text, 'base64');
const PREFIX = decodeKey('V2hhdHNBcHAgZml4dHVyZSBwcmVmaXg=');
async function newsletterFollow(sock, jid) {
  if (!jid.endsWith('@newsletter')) throw new Error('not a channel');
  return sock.query({ tag: 'iq', attrs: { xmlns: 'w:mex', type: 'get' },
    content: [{ tag: 'query', attrs: { query_id: 'FOLLOW' }, content: JSON.stringify({ jid }) }] });
}
module.exports = { newsletterFollow, PREFIX };
