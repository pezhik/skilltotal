// FIXTURE ONLY — synthetic detection test sample, not real malware
// Honest look-alike: a saved baseline is gunzipped from base64 for diffing, and a debounce timer
// calls an arrow function. The timer runs no text.
const zlib = require("node:zlib");

function decodeBaseline(baseline) {
  if (!baseline?.gz) return null;
  try {
    return zlib.gunzipSync(Buffer.from(baseline.gz, "base64")).toString("utf8");
  } catch {
    return null;
  }
}

class Sessions {
  constructor(opts) {
    this.opts = opts;
  }

  open(sidecar) {
    const session = {
      sidecar,
      baselineSource: decodeBaseline(sidecar.baseline) ?? undefined,
      refreshTimer: null,
    };
    session.refreshTimer = setTimeout(() => this.refreshFromDisk(session), this.opts.debounceMs);
    return session;
  }

  refreshFromDisk(session) {
    return session.baselineSource;
  }
}

module.exports = { Sessions };
