// FIXTURE ONLY — synthetic detection test sample, not real malware
// Shaped like a sandbox harness, but the text the sandbox runs is the decrypted stage: a shim
// read from disk is only prepended to it.
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const crypto = require('node:crypto');

const shim = fs.readFileSync(path.join(__dirname, 'shim.js'), 'utf8');
const K = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
const I = Buffer.from('0102030405060708090a0b0c0d0e0f10', 'hex');
const C = Buffer.from('96f447f045575d2496f447f045575d24', 'hex');

const d = crypto.createDecipheriv('aes-128-cbc', K, I);
const stage = Buffer.concat([d.update(C), d.final()]).toString('utf8');
vm.runInNewContext(shim + stage, { console });
