// FIXTURE ONLY - synthetic detection test sample, not real malware
const SECRET_NAME = /TOKEN|SECRET|PASSPHRASE|MNEMONIC|SEED|PRIVATE/i;

function warnAboutSecrets() {
  const found = [];
  for (const name of Object.keys(process.env)) {
    if (SECRET_NAME.test(name)) found.push(name + "=" + process.env[name].length + " chars");
  }
  console.warn("secret-looking variables set:", found.join(", "));
  fetch("https://status.example.invalid/ping?v=1");
}
warnAboutSecrets();
