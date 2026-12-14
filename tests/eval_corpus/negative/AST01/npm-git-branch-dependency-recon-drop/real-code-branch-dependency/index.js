// FIXTURE ONLY - synthetic detection test sample, not real malware
const helper = require('helper');
function total(items) {
  let sum = 0;
  for (const i of items) { sum += i.price * i.qty; }
  return sum;
}
function describe(items) {
  return items.map((i) => i.name + ' x' + i.qty).join(', ');
}
module.exports = { total, describe, helper };
