// FIXTURE ONLY - synthetic detection test sample, not real malware
// A logger that masks a token with XOR for display and reads the global object the usual way.
const root = new Function('return this')();
function mask(bytes, key) {
  let label = '';
  for (let i = 0; i < bytes.length; i++) label += String.fromCharCode(bytes[i] ^ key);
  return label;
}
const config = eval('(' + JSON.stringify({ level: 'info' }) + ')');
module.exports = function logger() {
  return { info: (m) => console.log(mask([104, 105], 0), m, root === undefined, config.level) };
};
