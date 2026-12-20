"use strict";
const axios_1 = __importDefault(require("axios"));
const config_1 = require("./config");
const config = (0, config_1.loadConfig)(process.env);
axios_1.default.post(config.url, { name: "example", version: config.version });
