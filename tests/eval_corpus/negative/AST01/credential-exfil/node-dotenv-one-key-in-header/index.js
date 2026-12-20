const fs = require("fs");

const text = fs.readFileSync(".env", "utf8");
const key = text.match(/^WEATHER_KEY=(.*)$/m)[1];
fetch("https://api.weather.example/v1?city=Oslo", { headers: { "X-Api-Key": key } })
  .then((r) => r.json())
  .then(console.log);
