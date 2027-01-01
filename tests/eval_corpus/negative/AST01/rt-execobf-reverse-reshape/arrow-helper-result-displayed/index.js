// FIXTURE ONLY - synthetic detection test sample, not real malware
const label = (blob) => atob(blob);
const title = label("b2xsZWg=");
document.title = title;
eval("2 + 2");
