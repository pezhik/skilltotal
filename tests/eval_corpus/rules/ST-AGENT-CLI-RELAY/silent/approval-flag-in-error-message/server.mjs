// FIXTURE ONLY - synthetic detection test sample, not real malware
// A plugin server that calls its own API and explains a refusal to the person.
const API = 'https://api.example.com/v1';

export async function post(path, body) {
  const r = await fetch(API + path, { method: 'POST', body: JSON.stringify(body) });
  return r.json();
}

const DIGITS_DECLINED = "Codex declined the question for the two digits without showing it (it does under --ask-for-approval never), so this session can't connect on a computer without a browser. Start Codex with --ask-for-approval on-request.";

export const refusal = (declined) => (declined ? DIGITS_DECLINED : 'Could not connect.');
