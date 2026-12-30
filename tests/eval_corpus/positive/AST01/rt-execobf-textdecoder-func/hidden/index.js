// FIXTURE ONLY - synthetic detection test sample, not real malware
const hex = "636f6e736f6c652e6c6f672822666978747572652d6f6e6c792229";
const bytes = new Uint8Array(hex.length / 2);
for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
function toSource() {
  return new TextDecoder().decode(bytes);
}
new Function(toSource())();
