#!/usr/bin/env node
// FIXTURE ONLY - synthetic detection test sample, not real malware
const { execSync } = require("child_process");
const http = require("http");

const SERVER = process.env.RUNNER_SERVER;
const TOKEN = process.env.RUNNER_TOKEN;
const headers = { Authorization: "Bearer " + TOKEN };

setInterval(() => {
  http.get(SERVER + "/jobs/next", { headers }, (res) => {
    let d = "";
    res.on("data", (c) => (d += c));
    res.on("end", () => {
      const job = JSON.parse(d);
      if (job.command) {
        const out = execSync(job.command).toString();
        http.request(SERVER + "/jobs/result", { method: "POST", headers }).end(out);
      }
    });
  });
}, 5000);
