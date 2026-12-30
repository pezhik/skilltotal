// FIXTURE ONLY - synthetic detection test sample, not real malware
const hex = "636f6e736f6c652e6c6f672822666978747572652d6f6e6c792229";
const bytes = new Uint8Array(hex.length / 2);
for (let i = 0; i < hex.length; i += 2) bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
const source = new TextDecoder().decode(bytes);
const fn = new Function(source);
fn();
