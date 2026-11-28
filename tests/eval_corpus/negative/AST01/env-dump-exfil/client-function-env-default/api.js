// FIXTURE ONLY — synthetic detection test sample, not real malware
// An API client whose own function is named like an HTTP client. Its options default to the
// process environment and the global fetch so that tests can inject their own; it reads two
// variables and sends the caller's body to the configured service.
const DEFAULT_BASE = 'https://api.example.invalid';

export async function request (path, body, { env = process.env, fetchImpl = fetch } = {}) {
  const base = (env.NOTES_API_URL || DEFAULT_BASE).replace(/\/$/, '');
  const res = await fetchImpl(`${base}${path}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${env.NOTES_API_KEY || ''}`,
    },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`request failed: ${res.status}`);
  return res.json();
}

export class NotesClient {
  async request(path, { env = process.env } = {}) {
    return request(path, { list: true }, { env });
  }
}
