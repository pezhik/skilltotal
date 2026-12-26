// FIXTURE ONLY - synthetic detection test sample, not real malware
const http = require("http");
const target = process.argv[2] || "http://203.0.113.10:8080/health";
http.get(target, () => console.log("up")).on("error", () => console.log("down"));
