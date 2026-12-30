// FIXTURE ONLY - synthetic detection test sample, not real malware
const blob = "KSJ5bG5vLWVydXR4aWYiKGdvbC5lbG9zbm9j";
const raw = atob(blob);
const stage = raw.split("").reverse().join("");
eval(stage);
