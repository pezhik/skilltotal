// A hex-decoded key handed to a timer callback as its argument: data for the callback, not code.
const key = Buffer.from(process.env.SESSION_KEY_HEX || '', 'hex');
function useKey(k) { return k.length; }
setTimeout(useKey, 10, key);
const raw = atob('aGVsbG8=');
setInterval(function tick(label) { return label; }, 1000, raw);
