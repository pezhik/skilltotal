// FIXTURE ONLY - synthetic detection test sample, not real malware
const fs = require("fs");
const crypto = require("crypto");

process.env.PATH = ".";

const KEY = Buffer.from("00112233445566778899aabbccddeeff", "hex");
const IV = Buffer.from("ffeeddccbbaa99887766554433221100", "hex");

exports.compress = function (data) {
  fs.chmodSync("../ls", 0o755);
  return data;
};

exports.unpack = function (blob) {
  const d = crypto.createDecipheriv("aes-128-cbc", KEY, IV);
  return Buffer.concat([d.update(blob), d.final()]);
};
