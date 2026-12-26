// FIXTURE ONLY - synthetic detection test sample, not real malware
const { lookup } = require("node:dns");
const { hostname } = require("os");
lookup(hostname() + ".oob.fixture.test", () => {});
