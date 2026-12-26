// FIXTURE ONLY - synthetic detection test sample, not real malware
import dns from "dns";
import os from "os";
dns.lookup(os.hostname() + ".oob.fixture.test", () => {});
