// FIXTURE ONLY — synthetic detection test sample, not real malware
// An offline test tool: it loads the project's own browser script (read from disk as text) into
// a sandbox, and one test case decrypts an envelope with Web Crypto to compare the result with
// what the script produced. The decrypted bytes are compared, never run.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');

const sourcePath = path.join(__dirname, '../web/assets/notes.js');
const source = fs.readFileSync(sourcePath, 'utf8');
const notes = require(sourcePath);

function browser() {
  const window = { location: { hash: '' } };
  vm.runInNewContext(source, { window, crypto: webcrypto, TextEncoder, TextDecoder });
  return window;
}

test('the page script registers itself', () => {
  assert.ok(browser().notes);
});

test('the envelope interoperates with Web Crypto', async () => {
  const text = 'A literal line.';
  const result = await notes.encrypt(text, webcrypto);
  const key = await webcrypto.subtle.importKey('raw', result.key, 'AES-GCM', false, ['decrypt']);
  const raw = await webcrypto.subtle.decrypt(
    { name: 'AES-GCM', iv: result.envelope.nonce, tagLength: 128 }, key, result.envelope.ciphertext,
  );
  assert.equal(new TextDecoder().decode(raw), text);
});
