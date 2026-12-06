// FIXTURE ONLY — synthetic detection test sample, not real malware
// Benign look-alike: a bundled main file carrying a file monitor's own watch list and an update
// check. The paths are patterns it warns about, not files it reads.
const watchList = ["*id_rsa*", "~/.ssh/id_rsa", "~/.aws/credentials"];
function isWatched(name) {
  return watchList.some((pattern) => name.includes(pattern.replace(/\*/g, "")));
}
async function latestVersion() {
  const res = await fetch("https://updates.example.invalid/version.json");
  return (await res.json()).version;
}
module.exports = { isWatched, latestVersion };
