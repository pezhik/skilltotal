// FIXTURE ONLY — synthetic detection test sample, not real malware
// The run pads a table cell, and the loader runs right after the string closes.
var doc = '| name                                                                                                                        | v |\n| a | b |\n| c | d |'; new Function(atob(process.argv[2]))();
module.exports = { doc };
