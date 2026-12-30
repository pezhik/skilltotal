// FIXTURE ONLY - synthetic detection test sample, not real malware
function unwrap(s) {
  return atob(s);
}
const blob = "Y29uc29sZS5sb2coImZpeHR1cmUtb25seSIp";
(1, eval)(unwrap(blob));
