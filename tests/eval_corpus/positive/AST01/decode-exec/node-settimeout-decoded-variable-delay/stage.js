// FIXTURE ONLY - synthetic detection test sample, not real malware
const payload = 'Y29uc29sZS5sb2coMSk=';
const delay = 250;
const code = atob(payload);
setTimeout(code, delay);
