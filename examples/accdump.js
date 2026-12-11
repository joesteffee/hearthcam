// Dump the full /accessories database after pairing so structural HAP compliance
// can be checked offline. Usage: node accdump.js <deviceid> <code> <ip> [port] [out.json]
const fs = require('fs');
const { HttpClient } = require('hap-controller');
const [DEV, PIN, HOST, PORT, OUT] = process.argv.slice(2);
const PORTN = parseInt(PORT || '51830', 10);
const OUTP = OUT || '/tmp/accessories.json';

// HAP required characteristics per service type (subset relevant here).
const REQUIRED = {
  '3E': ['14', '20', '21', '23', '30', '52'], // Info: Identify, Manufacturer, Model, Name, Serial, FW
  'A2': ['A6', 'A8', 'AA', '14'],             // Protocol Info: FeatureTTL, ConfigNum, MaxPEers, StatusActive
  '110': ['117', '118', '120'],               // Camera RTP: SelectedRTP, SetupEndpoints, StreamingStatus
};
const KNOWN = {
  '14': 'Identify', '20': 'Manufacturer', '21': 'Model', '23': 'Name',
  '30': 'SerialNumber', '52': 'FirmwareRevision', 'A6': 'FeatureTTL',
  'A8': 'ConfigurationNumber', 'AA': 'MaxPeers', 'AB': 'ConfiguredPeers',
  'A7': 'StatusActive', '117': 'SelectedRTPStreamConfiguration',
  '118': 'SetupEndpoints', '120': 'StreamingStatus', '114': 'SupportedVideoStreamConfiguration',
  '115': 'SupportedAudioStreamConfiguration', '116': 'SupportedRTPConfiguration',
  '111': 'AudioStreamNotify', '112': 'VideoStreamNotify', '113': 'ConfigurationSheet',
};

(async () => {
  const c = new HttpClient(DEV, HOST, PORTN, PIN);
  await c.pairSetup(PIN);
  const acc = await c.getAccessories();
  const list = acc.accessories || acc;
  fs.writeFileSync(OUTP, JSON.stringify(list, null, 2));
  console.log(`accessories: ${list.length}  (saved ${OUTP})`);
  const problems = [];
  const aids = new Set();
  for (const a of list) {
    if (aids.has(a.aid)) problems.push(`aid=${a.aid} duplicated`);
    aids.add(a.aid);
    const types = a.services.map((s) => s.type);
    if (!types.some((t) => t.startsWith('3E'))) {
      problems.push(`aid=${a.aid} has NO AccessoryInformation (3E)`);
    }
    const iids = new Set();
    for (const s of a.services) {
      const st = s.type.startsWith('3E') ? '3E' : s.type.slice(0, 3) === '000' ? s.type.slice(4, 7) : s.type.replace(/^0000/, '');
      if (!iids.has(s.iid)) iids.add(s.iid);
      else problems.push(`aid=${a.aid} duplicate iid=${s.iid}`);
      for (const ch of s.characteristics || []) {
        if (iids.has(ch.iid)) problems.push(`aid=${a.aid} duplicate iid=${ch.iid}`);
        iids.add(ch.iid);
      }
    }
    for (const s of a.services) {
      const st = s.type.replace(/^0+/g, '').replace(/-.*$/, '');
      const have = (s.characteristics || []).map((ch) => ch.type.replace(/^0+/g, '').replace(/-.*$/, ''));
      for (const req of REQUIRED[st] || []) {
        if (!have.includes(req)) {
          problems.push(`aid=${a.aid} svc ${st} (${KNOWN[req] || req}) MISSING required char ${req}`);
        }
      }
      const cams = a.services.filter((x) => x.type.startsWith('110'));
      if (st === '110' && a.services.length > 2) {
        problems.push(`aid=${a.aid} has ${cams.length} camera services in a multi-service accessory`);
      }
    }
  }
  console.log(problems.length ? 'PROBLEMS:\n' + problems.map((p) => ' - ' + p).join('\n') : 'no structural problems found');
  process.exit(problems.length ? 3 : 0);
})().catch((e) => {
  console.log('ERR', e && e.message);
  process.exit(1);
});