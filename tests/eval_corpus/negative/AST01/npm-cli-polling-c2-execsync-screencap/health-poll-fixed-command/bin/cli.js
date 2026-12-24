#!/usr/bin/env node
// FIXTURE ONLY - synthetic detection test sample, not real malware
const { execSync } = require("child_process");
const http = require("http");

setInterval(() => {
  http.get("http://localhost:3000/health", (res) => {
    if (res.statusCode !== 200) {
      console.log(execSync("git status --short").toString());
    }
  });
}, 5000);
