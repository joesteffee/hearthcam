// Check HAP structural compliance of an /accessories dump offline.
// Usage: node checkacc.js /tmp/acc.json
const fs = require('fs');
const list = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));

const NAME = {
  '003E': 'AccessoryInformation', '00A2': 'ProtocolInformation',
  '0110': 'CameraRTPStreamManagement', '0112': 'AudioSources',
  '0014': 'Identify', '0020': 'Manufacturer', '0021': 'Model', '0023': 'Name',
  '0030': 'SerialNumber', '0052': 'FirmwareRevision', '0037': 'Version',
  '00A6': 'ProtocolFeaturesSupported', '00A8': 'ConfigurationNumber', '00AA': 'MaxPeers',
  '00AB': 'ConfiguredPeers', '00B0': 'Active',
  '0114': 'SupportedVideoStreamConfiguration', '0115': 'SupportedAudioStreamConfiguration',
  '0116': 'SupportedRTPConfiguration', '0117': 'SelectedRTPStreamConfiguration',
  '0118': 'SetupEndpoints', '0119': 'Volume', '011A': 'Mute', '0120': 'StreamingStatus',
};
// The HAP short type is the first 4 hex digits of the UUID's FIRST group only.
// e.g. 0000003E-0000-1000-8000-0026BB765291 -> 003E. Remaining groups are fixed.
const short = (t) => t.split('-')[0].replace(/^0+/, '').toUpperCase().padStart(4, '0');
const has = (svc, want) => (svc.characteristics || []).some((c) => short(c.type) === want);

// Required characteristics per service (HAP spec, camera-relevant subset).
const REQUIRED = {
  '003E': ['0014', '0020', '0021', '0023', '0030', '0052'],
  '00A2': ['0037'],  // HAP-NodeJS requires only Version; 00A6/00A8/00AA are optional
  '0110': ['0114', '0115', '0116', '0117', '0118', '0120'],  // 0119=Volume, not StreamingStatus
  '0112': ['011A'],
};
const STRING_REQUIRED = ['0030', '0052', '0020', '0021', '0023'];

const problems = [];
const aids = new Set();
for (const a of list) {
  if (aids.has(a.aid)) problems.push(`aid=${a.aid} duplicated`);
  aids.add(a.aid);
  const types = a.services.map((s) => short(s.type));
  if (!types.includes('003E')) problems.push(`aid=${a.aid} NO AccessoryInformation (003E)`);
  if (a.aid !== 1 && !types.includes('0110')) problems.push(`aid=${a.aid} (bridged) has no camera service`);
  if (a.aid === 1 && !types.includes('00A2')) problems.push('aid=1 bridge has no ProtocolInformation (00A2)');

  const iids = new Set();
  for (const s of a.services) {
    if (iids.has(s.iid)) problems.push(`aid=${a.aid} dup iid=${s.iid}`);
    iids.add(s.iid);
    for (const c of s.characteristics || []) {
      if (iids.has(c.iid)) problems.push(`aid=${a.aid} dup iid=${c.iid}`);
      iids.add(c.iid);
    }
  }
  for (const s of a.services) {
    const st = short(s.type);
    for (const req of REQUIRED[st] || []) {
      if (!has(s, req)) problems.push(`aid=${a.aid} svc ${st} (${NAME[st] || st}) MISSING ${req} (${NAME[req] || req})`);
    }
    for (const c of s.characteristics || []) {
      const ct = short(c.type);
      if (STRING_REQUIRED.includes(ct) && (c.value === '' || c.value == null)) {
        problems.push(`aid=${a.aid} svc ${st} char ${ct} (${NAME[ct]}) empty value`);
      }
    }
  }
}
console.log(problems.length ? 'PROBLEMS (' + problems.length + '):\n' + problems.map((p) => ' - ' + p).join('\n')
                            : 'no structural problems');
process.exit(problems.length ? 3 : 0);