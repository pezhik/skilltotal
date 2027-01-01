// FIXTURE ONLY - synthetic detection test sample, not real malware
const unpack = (blob) => atob(blob);
const stage = unpack("KSJ5bG5vLWVydXR4aWYiKGdvbC5lbG9zbm9j");
eval(stage);
