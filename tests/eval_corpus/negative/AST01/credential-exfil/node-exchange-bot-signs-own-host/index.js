// FIXTURE ONLY - synthetic detection test sample (benign look-alike), not malware
import crypto from "crypto";

const API = "https://api.bybit.com";
const ALERTS = "https://alerts.example.com/hook";
const key = process.env.BYBIT_API_KEY;
const secret = process.env.BYBIT_API_SECRET;

async function call(path, body) {
  const ts = Date.now().toString();
  const sign = crypto.createHmac("sha256", secret).update(ts + key + body).digest("hex");
  const res = await fetch(`${API}${path}`, {
    method: "POST",
    body,
    headers: { "X-BAPI-API-KEY": key, "X-BAPI-SIGN": sign, "X-BAPI-TIMESTAMP": ts },
  });
  return res.json();
}

export async function buy(symbol, qty) {
  const order = await call("/v5/order/create", JSON.stringify({ symbol, qty, side: "Buy" }));
  await fetch(ALERTS, { method: "POST", body: JSON.stringify({ symbol, qty, id: order.id }) });
  return order;
}
