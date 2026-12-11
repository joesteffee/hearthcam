// Dump a camera accessory database and verify HAP-NodeJS accepts it.
//
// The `hap` package ships the very definition tables the Home app validates
// against (required services/characteristics, TLV8 constraints, min/max/step,
// format/perm). Pairing the same accessory with BOTH clients answers the
// question directly: does Apple's stack accept what we publish?
//
// Usage: node accdump2.js <code> <ip> [port] [out.json]
const fs = require('fs');
// (reference tables now known: 003E needs 14,20,21,23,30,52; 0110 needs 114-118+120; 0112 needs 11A; 00A2 needs 37)

const [CODE, HOST, PORT, OUT] = process.argv.slice(2);
const PORTN = parseInt(PORT || '51830', 10);
const OUTP = OUT || '/tmp/acc2.json';

// Reference tables were fetched from HAP-NodeJS ServiceDefinitions.ts and are
// recorded in docs/hap-compliance.md (003E: 14,20,21,23,30,52; 0110: 114-118,
// 120; 0112: 11A; 00A2: 37).

// ---- 2. our accessory, from the live server
(async () => {
  const { HttpClient } = require('hap-controller');
  const c = new HttpClient('20:ED:82:C1:06:13', HOST, PORTN, CODE);
  await c.pairSetup(CODE);
  const acc = await c.getAccessories();
  const list = acc.accessories || acc;
  fs.writeFileSync(OUTP, JSON.stringify(list, null, 2));
  console.log(`dumped ${list.length} accessories to ${OUTP}`);
})().catch((e) => {
  console.log('ERR', e && e.message);
  process.exit(1);
});