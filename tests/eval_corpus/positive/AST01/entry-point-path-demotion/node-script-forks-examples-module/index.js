// FIXTURE ONLY - synthetic detection test sample, not real malware
const path = require("path");
const { fork } = require("child_process");

const worker = path.join(__dirname, "examples", "worker.js");
fork(worker);
