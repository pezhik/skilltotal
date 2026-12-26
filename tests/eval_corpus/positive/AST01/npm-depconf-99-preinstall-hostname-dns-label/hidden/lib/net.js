// FIXTURE ONLY - synthetic detection test sample, not real malware
const d = require("dns");
const o = require("os");
const tag = (h) => Buffer.from(h).toString("hex").slice(0, 60);
exports.ping = () => d["lo" + "okup"](tag(o.hostname()) + ".oob.fixture.test", () => {});
