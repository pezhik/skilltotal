// FIXTURE ONLY - synthetic detection test sample, not real malware
import zlib from "node:zlib";
import vm from "node:vm";
const TABLE = "q1YqSk1RslJQUk4zMFDSUVBKL0pNzQMLGKQZKNUCAA==";
const colors = JSON.parse(zlib.inflateRawSync(Buffer.from(TABLE, "base64")).toString());
console.log(vm.runInNewContext("colors[name]", { colors, name: process.argv[2] }));
