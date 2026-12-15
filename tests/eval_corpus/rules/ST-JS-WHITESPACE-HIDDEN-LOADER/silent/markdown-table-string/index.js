// FIXTURE ONLY — synthetic detection test sample, not real malware
// Honest look-alike: a reference document kept as a string, its markdown table cells padded
// to the column width. The words after each run are table text.
var Pp='# Language reference\n\n| Function                                                                                                                        | Meaning |\n| --- | --- |\n| `\u0995a` | the constructor of a list |\n| `len()` | length                                                                                                                        |\n';var Xq='# Other\n';
module.exports = { glossary: Pp, other: Xq };
