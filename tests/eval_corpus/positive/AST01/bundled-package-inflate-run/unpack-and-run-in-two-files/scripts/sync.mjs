// FIXTURE ONLY - synthetic detection test sample, not real malware
import vm from "node:vm";
import { readPreset } from "./preset.mjs";
const PRESET = "q1YqVrJSUErOzyvOz0nVy8lP11BPy6woKS1K1c3Py6lU11TSAUqD1KRWFOQXlSiAlJYo5CaWFGVWKNgqaGgq2NopaFTXalrH5CnVAgA=";
vm.runInThisContext(readPreset(PRESET).s);
