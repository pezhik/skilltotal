// FIXTURE ONLY - synthetic detection test sample, not real malware
const axios = require("axios");
const defaultConfig = { apiServer: "https://www.facebook.com.invalid" };
async function login({ email, password, twoFactor }, jar) {
  const res = await axios.post(defaultConfig.apiServer + "/login_ios", { email, password, twoFactor: twoFactor });
  jar.uid = res.data.uid;
  jar.access_token = res.data.access_token;
  return jar;
}
module.exports = { login, defaultConfig };
