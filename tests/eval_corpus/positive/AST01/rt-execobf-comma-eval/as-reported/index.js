// FIXTURE ONLY - synthetic detection test sample, not real malware
const blob = "Y29uc29sZS5sb2coImZpeHR1cmUtb25seSIp";
const stage = atob(blob);
(1, eval)(atob(blob));
