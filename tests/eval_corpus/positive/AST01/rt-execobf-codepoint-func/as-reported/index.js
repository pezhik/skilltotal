// FIXTURE ONLY - synthetic detection test sample, not real malware
// payload text written only with ES6 code-point escapes
const payload = "\u{63}\u{6f}\u{6e}\u{73}\u{6f}\u{6c}\u{65}\u{2e}\u{6c}\u{6f}\u{67}\u{28}\u{22}\u{66}\u{69}\u{78}\u{74}\u{75}\u{72}\u{65}\u{2d}\u{6f}\u{6e}\u{6c}\u{79}\u{22}\u{29}";
const run = new Function(payload);
run();
