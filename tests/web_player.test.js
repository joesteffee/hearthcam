'use strict';

const { test } = require('node:test');
const assert = require('node:assert');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

// Load app.js into a VM context with minimal DOM stubs
const appPath = path.join(__dirname, '..', 'web', 'static', 'app.js');
const appSource = fs.readFileSync(appPath, 'utf8');

function createContext() {
  const sandbox = {
    console,
    URL,
    setTimeout,
    Uint8Array,
    DataView,
    Array,
    Math,
    String,
    Number,
    Boolean,
    Object,
    Promise,
    Error,
    BigInt,
    document: {
      body: { dataset: {} },
      getElementById: () => null,
      querySelector: () => null,
      createElement: () => ({
        appendChild: () => {},
        addEventListener: () => {},
        removeEventListener: () => {},
        querySelector: () => null,
        style: {},
      }),
      querySelectorAll: () => [],
    },
    window: {},
  };

  // Add exports object to sandbox before running
  sandbox.__exports = {};

  const context = vm.createContext(sandbox);
  // Append code to assign functions to sandbox.__exports
  const script = appSource + '\n__exports.mimeFromMp4 = mimeFromMp4;\n__exports.SegmentPlayer = SegmentPlayer;\n__exports.normalizeFragments = normalizeFragments;\n__exports.LiveTile = LiveTile;';
  vm.runInContext(script, context);
  return sandbox;
}

// MP4 box builder - creates a box with 4-byte size, 4-byte type, then content
function buildBox(type, content) {
  const size = 8 + content.length;
  const buf = Buffer.alloc(size);
  buf.writeUInt32BE(size, 0);
  buf.write(type, 4, 'ascii');
  content.copy(buf, 8);
  return buf;
}

// Build moov box with video and optional audio tracks
function buildMoov(videoType, audioType, hasEsds) {
  const traks = [];

  // === VIDEO TRACK ===
  let configBox;
  if (videoType === 'avc1' || videoType === 'avc3') {
    const avcC = Buffer.alloc(7);
    avcC[0] = 1; // version
    avcC[1] = 0x64; // profile (High)
    avcC[2] = 0x00; // compat
    avcC[3] = 0x1f; // level 3.1
    configBox = buildBox('avcC', avcC);
  } else {
    const hvcC = Buffer.alloc(23);
    hvcC[0] = 1; // version
    hvcC[1] = 0x01; // profile_space=0, tier=0, profile_idc=1
    hvcC[12] = 93; // level 3.1
    configBox = buildBox('hvcC', hvcC);
  }

  const reserved = Buffer.alloc(78, 0);
  const videoSampleEntry = Buffer.concat([reserved, configBox]);
  const videoSampleBox = buildBox(videoType, videoSampleEntry);

  const stsdHeader = Buffer.alloc(8);
  stsdHeader.writeUInt32BE(1, 4); // 1 entry
  const stsd = buildBox('stsd', Buffer.concat([stsdHeader, videoSampleBox]));

  const stbl = buildBox('stbl', stsd);
  const minf = buildBox('minf', stbl);
  const mdia = buildBox('mdia', minf);
  const trak = buildBox('trak', mdia);
  traks.push(trak);

  // === AUDIO TRACK (optional) ===
  if (audioType === 'mp4a') {
    let esdsContent;
    if (hasEsds) {
      // Build esds that parseEsds can handle.
      // The parser skips 4 bytes, then loops reading: tag(1) + length(varint) + data
      // For tag 0x03: reads flags at pos+2, then pos += 3, checks optional fields
      // For tag 0x04: pos += 13 (hardcoded)
      // For tag 0x05: reads audioObjectType from first byte >> 3

      // Layout after 4-byte header:
      // [4] tag=0x03, [5] len=3, [6-7] ES_ID, [8] flags=0, pos becomes 9
      // [9] tag=0x04, [10] len=13, [11-23] 13 bytes, pos becomes 24
      // [24] tag=0x05, [25] len=2, [26-27] data where [26]>>3 = AOT

      const esdsBody = Buffer.alloc(28);
      let pos = 4;

      // Tag 0x03: ES_Descriptor (len=3 for ES_ID + flags)
      esdsBody[pos++] = 0x03;
      esdsBody[pos++] = 0x03; // length = 3
      esdsBody[pos++] = 0x00; esdsBody[pos++] = 0x01; // ES_ID (2 bytes)
      esdsBody[pos++] = 0x00; // flags = 0 (no optional fields)
      // Parser will do pos += 3, so pos = 9

      // Tag 0x04: DecoderConfigDescriptor
      esdsBody[pos++] = 0x04;
      esdsBody[pos++] = 0x0D; // length = 13
      for (let i = 0; i < 13; i++) esdsBody[pos++] = 0x00;
      // Parser will do pos += 13, so pos = 24

      // Tag 0x05: DecoderSpecificInfo
      esdsBody[pos++] = 0x05;
      esdsBody[pos++] = 0x02; // length = 2
      esdsBody[pos++] = 0x10; // 00010 000 -> audioObjectType = 2 (AAC-LC)
      esdsBody[pos++] = 0x00;

      esdsContent = esdsBody.slice(0, pos);
    } else {
      // Invalid/empty esds
      esdsContent = Buffer.alloc(4);
    }

    const esdsBox = buildBox('esds', esdsContent);
    // mp4a sample entry: 28 bytes reserved + esds
    const audioSampleEntry = Buffer.concat([Buffer.alloc(28, 0), esdsBox]);
    const audioSampleBox = buildBox('mp4a', audioSampleEntry);

    const audioStsdHeader = Buffer.alloc(8);
    audioStsdHeader.writeUInt32BE(1, 4);
    const audioStsd = buildBox('stsd', Buffer.concat([audioStsdHeader, audioSampleBox]));

    const audioStbl = buildBox('stbl', audioStsd);
    const audioMinf = buildBox('minf', audioStbl);
    const audioMdia = buildBox('mdia', audioMinf);
    const audioTrak = buildBox('trak', audioMdia);
    traks.push(audioTrak);
  }

  return buildBox('moov', Buffer.concat(traks));
}

function buildMdat(contentSize) {
  const content = Buffer.alloc(contentSize, 0xAB);
  return buildBox('mdat', content);
}

test('mimeFromMp4: H.264 without audio', () => {
  const ctx = createContext();
  const buf = Buffer.concat([buildMdat(1024), buildMoov('avc1', null, false)]);
  const result = ctx.__exports.mimeFromMp4(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length));
  assert.ok(result !== null, 'Expected non-null result');
  assert.match(result, /^video\/mp4;codecs="avc1\./);
});

test('mimeFromMp4: H.264 + AAC', () => {
  const ctx = createContext();
  const buf = Buffer.concat([buildMdat(1024), buildMoov('avc1', 'mp4a', true)]);
  const result = ctx.__exports.mimeFromMp4(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length));
  assert.ok(result !== null, 'Expected non-null result');
  assert.match(result, /^video\/mp4;codecs="avc1\.[^"]+,mp4a\.40\./);
});

test('mimeFromMp4: hev1 + AAC', () => {
  const ctx = createContext();
  const buf = Buffer.concat([buildMdat(1024), buildMoov('hev1', 'mp4a', true)]);
  const result = ctx.__exports.mimeFromMp4(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length));
  assert.ok(result !== null, 'Expected non-null result');
  assert.match(result, /^video\/mp4;codecs="hev1\.[^"]+,mp4a\.40\./);
});

test('mimeFromMp4: garbage, truncated and empty buffers return null', () => {
  const ctx = createContext();

  const garbage = Buffer.from([0x00, 0x01, 0x02, 0x03, 0xFF]);
  assert.strictEqual(ctx.__exports.mimeFromMp4(garbage.buffer.slice(garbage.byteOffset, garbage.byteOffset + garbage.length)), null);

  const empty = Buffer.alloc(0);
  assert.strictEqual(ctx.__exports.mimeFromMp4(empty.buffer.slice(empty.byteOffset, empty.byteOffset + empty.length)), null);

  const truncated = Buffer.from([0x00, 0x00, 0x00, 0x10, 0x6D, 0x6F, 0x6F, 0x76]);
  assert.strictEqual(ctx.__exports.mimeFromMp4(truncated.buffer.slice(truncated.byteOffset, truncated.byteOffset + truncated.length)), null);
});

test('mimeFromMp4: mp4a track with no esds returns null', () => {
  const ctx = createContext();
  const buf = Buffer.concat([buildMdat(1024), buildMoov('avc1', 'mp4a', false)]);
  const result = ctx.__exports.mimeFromMp4(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length));
  assert.strictEqual(result, null);
});

test('mimeFromMp4: truncated mdat after moov still works', () => {
  const ctx = createContext();
  const buf = Buffer.concat([buildMoov('avc1', null, false), Buffer.from([0x00, 0x00, 0x00, 0x10, 0x6D, 0x64, 0x61, 0x74])]);
  const result = ctx.__exports.mimeFromMp4(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length));
  assert.ok(result !== null, 'Expected non-null result');
  assert.match(result, /^video\/mp4;codecs="avc1\./);
});

// Fake MediaSource and SourceBuffer for SegmentPlayer tests
function createFakeMediaSource(options = {}) {
  const { quotaExceeded } = options;
  let appendCount = 0;
  let lastMime = null;

  const sb = {
    mode: null,
    updating: false,
    addEventListener: (event, handler) => {
      if (event === 'updateend') sb._updateEndHandler = handler;
      if (event === 'error') sb._errorHandler = handler;
    },
    removeEventListener: (event, handler) => {
      if (event === 'updateend' && sb._updateEndHandler === handler) sb._updateEndHandler = null;
      if (event === 'error' && sb._errorHandler === handler) sb._errorHandler = null;
    },
    appendBuffer: (buffer) => {
      appendCount++;

      if (options.simulateTrackMismatch) {
        setTimeout(() => {
          if (sb._errorHandler) sb._errorHandler();
          setTimeout(() => {
            if (sb._updateEndHandler) sb._updateEndHandler();
          }, 5);
        }, 5);
        return;
      }

      if (quotaExceeded && appendCount <= quotaExceeded) {
        // Throw QuotaExceededError synchronously (like real MSE does)
        const err = new Error('Quota exceeded');
        err.name = 'QuotaExceededError';
        err.code = 22;
        throw err;
      }

      setTimeout(() => {
        if (sb._updateEndHandler) sb._updateEndHandler();
      }, 5);
    },
    changeType: (mime) => {
      lastMime = mime;
    },
    remove: (start, end) => {
      if (sb._removeCallback) sb._removeCallback(start, end);
      setTimeout(() => {
        if (sb._updateEndHandler) sb._updateEndHandler();
      }, 5);
    }
  };

  const ms = {
    readyState: 'closed',
    addEventListener: (event, handler) => {
      if (event === 'sourceopen') {
        ms._sourceOpenHandler = handler;
        setTimeout(() => {
          ms.readyState = 'open';
          if (handler) handler();
        }, 5);
      }
    },
    addSourceBuffer: (mime) => {
      lastMime = mime;
      return sb;
    },
    endOfStream: () => {
      ms.readyState = 'ended';
    }
  };

  return {
    ms,
    sb,
    getAppendCount: () => appendCount,
    getLastMime: () => lastMime
  };
}

test('SegmentPlayer: opens with the segment\'s own type', async () => {
  const ctx = createContext();
  const SegmentPlayer = ctx.__exports.SegmentPlayer;

  const fake = createFakeMediaSource();

  class FakeMediaSource {
    constructor() {
      return fake.ms;
    }
  }
  FakeMediaSource.isTypeSupported = () => true;

  ctx.window.MediaSource = FakeMediaSource;
  ctx.MediaSource = FakeMediaSource;
  ctx.URL.createObjectURL = () => 'blob:fake';
  ctx.URL.revokeObjectURL = () => {};

  const video = {
    src: null,
    buffered: { length: 0, start: () => 0, end: () => 0 },
    currentTime: 0,
    removeAttribute: () => {},
    load: () => {}
  };

  const player = new SegmentPlayer(video);
  const buf = Buffer.concat([buildMdat(1024), buildMoov('avc1', null, false)]);
  await player.push(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length));

  assert.ok(player.mime, 'Expected mime to be set');
  assert.match(player.mime, /^video\/mp4;codecs="avc1\./);
});

test('SegmentPlayer: video-only segment plays', async () => {
  const ctx = createContext();
  const SegmentPlayer = ctx.__exports.SegmentPlayer;

  const fake = createFakeMediaSource();

  class FakeMediaSource {
    constructor() {
      return fake.ms;
    }
  }
  FakeMediaSource.isTypeSupported = () => true;

  ctx.window.MediaSource = FakeMediaSource;
  ctx.MediaSource = FakeMediaSource;
  ctx.URL.createObjectURL = () => 'blob:fake';
  ctx.URL.revokeObjectURL = () => {};

  const video = {
    src: null,
    buffered: { length: 0, start: () => 0, end: () => 0 },
    currentTime: 0,
    removeAttribute: () => {},
    load: () => {}
  };

  const player = new SegmentPlayer(video);
  const buf = Buffer.concat([buildMdat(1024), buildMoov('avc1', null, false)]);
  await player.push(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length));

  assert.ok(player.sb, 'Expected source buffer to be created');
  assert.ok(fake.getAppendCount() >= 1, 'Expected at least one append');
});

test('SegmentPlayer: type change calls changeType', async () => {
  const ctx = createContext();
  const SegmentPlayer = ctx.__exports.SegmentPlayer;

  const fake = createFakeMediaSource();
  let changeTypeCalled = false;
  const origChangeType = fake.sb.changeType;
  fake.sb.changeType = (mime) => {
    changeTypeCalled = true;
    origChangeType.call(fake.sb, mime);
  };

  class FakeMediaSource {
    constructor() {
      return fake.ms;
    }
  }
  FakeMediaSource.isTypeSupported = () => true;

  ctx.window.MediaSource = FakeMediaSource;
  ctx.MediaSource = FakeMediaSource;
  ctx.URL.createObjectURL = () => 'blob:fake';
  ctx.URL.revokeObjectURL = () => {};

  const video = {
    src: null,
    buffered: { length: 0, start: () => 0, end: () => 0 },
    currentTime: 0,
    removeAttribute: () => {},
    load: () => {}
  };

  const player = new SegmentPlayer(video);

  // Push avc1 segment
  const buf1 = Buffer.concat([buildMdat(1024), buildMoov('avc1', null, false)]);
  await player.push(buf1.buffer.slice(buf1.byteOffset, buf1.byteOffset + buf1.length));

  // Wait for first append to complete
  await new Promise(resolve => setTimeout(resolve, 20));

  // Push hev1 segment (type change)
  const buf2 = Buffer.concat([buildMdat(1024), buildMoov('hev1', null, false)]);
  await player.push(buf2.buffer.slice(buf2.byteOffset, buf2.byteOffset + buf2.length));

  // Wait for pump to process
  await new Promise(resolve => setTimeout(resolve, 20));

  assert.ok(changeTypeCalled, 'Expected changeType to be called');
});

test('SegmentPlayer: rejected append sets player.error and calls onerror once', async () => {
  const ctx = createContext();
  const SegmentPlayer = ctx.__exports.SegmentPlayer;

  const fake = createFakeMediaSource({ simulateTrackMismatch: true });

  class FakeMediaSource {
    constructor() {
      return fake.ms;
    }
  }
  FakeMediaSource.isTypeSupported = () => true;

  ctx.window.MediaSource = FakeMediaSource;
  ctx.MediaSource = FakeMediaSource;
  ctx.URL.createObjectURL = () => 'blob:fake';
  ctx.URL.revokeObjectURL = () => {};

  const video = {
    src: null,
    buffered: { length: 0, start: () => 0, end: () => 0 },
    currentTime: 0,
    error: { message: 'test error' },
    removeAttribute: () => {},
    load: () => {}
  };

  const player = new SegmentPlayer(video);
  let errorCount = 0;
  player.onerror = () => errorCount++;

  const buf = Buffer.concat([buildMdat(1024), buildMoov('avc1', null, false)]);
  await player.push(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length));

  await new Promise(resolve => setTimeout(resolve, 50));

  assert.ok(player.error, 'Expected player.error to be set');
  assert.strictEqual(errorCount, 1, 'Expected onerror to be called exactly once');
});

test('SegmentPlayer: permanent QuotaExceededError ends in player.error after exactly 4 append attempts', async () => {
  const ctx = createContext();
  const SegmentPlayer = ctx.__exports.SegmentPlayer;

  const fake = createFakeMediaSource({ quotaExceeded: 999 });

  class FakeMediaSource {
    constructor() {
      return fake.ms;
    }
  }
  FakeMediaSource.isTypeSupported = () => true;

  ctx.window.MediaSource = FakeMediaSource;
  ctx.MediaSource = FakeMediaSource;
  ctx.URL.createObjectURL = () => 'blob:fake';
  ctx.URL.revokeObjectURL = () => {};

  const video = {
    src: null,
    buffered: {
      length: 1,
      start: () => 0,
      end: () => 100
    },
    currentTime: 50,
    removeAttribute: () => {},
    load: () => {}
  };

  const player = new SegmentPlayer(video);
  const buf = Buffer.concat([buildMdat(1024), buildMoov('avc1', null, false)]);

  try {
    await player.push(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length));
  } catch (e) {
    // Expected to fail
  }

  // Wait for all retry attempts (4 attempts with evictOld in between)
  await new Promise(resolve => setTimeout(resolve, 200));

  // Code does 3 attempts in the while loop, then 1 more in the if block = 4 total
  assert.strictEqual(fake.getAppendCount(), 4, 'Expected exactly 4 append attempts');
  assert.ok(player.error, 'Expected player.error to be set');
});

test('SegmentPlayer: reset() during an append does not leave the next pump stuck', async () => {
  const ctx = createContext();
  const SegmentPlayer = ctx.__exports.SegmentPlayer;

  const fake = createFakeMediaSource();

  class FakeMediaSource {
    constructor() {
      return fake.ms;
    }
  }
  FakeMediaSource.isTypeSupported = () => true;

  ctx.window.MediaSource = FakeMediaSource;
  ctx.MediaSource = FakeMediaSource;
  ctx.URL.createObjectURL = () => 'blob:fake';
  ctx.URL.revokeObjectURL = () => {};

  const video = {
    src: null,
    buffered: { length: 0, start: () => 0, end: () => 0 },
    currentTime: 0,
    removeAttribute: () => {},
    load: () => {}
  };

  const player = new SegmentPlayer(video);
  const buf = Buffer.concat([buildMdat(1024), buildMoov('avc1', null, false)]);

  // Start push (will be async)
  const pushPromise = player.push(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length));

  // Wait a bit for pump to start, then reset
  await new Promise(resolve => setTimeout(resolve, 10));
  player.reset();

  // Wait for first push to settle
  await pushPromise.catch(() => {});

  // Give it a moment
  await new Promise(resolve => setTimeout(resolve, 10));

  // Push again - should work and not be stuck
  const buf2 = Buffer.concat([buildMdat(1024), buildMoov('avc1', null, false)]);
  await player.push(buf2.buffer.slice(buf2.byteOffset, buf2.byteOffset + buf2.length));

  // Wait for second push to complete
  await new Promise(resolve => setTimeout(resolve, 20));

  assert.strictEqual(player.busy, false, 'Expected player not to be busy');
  assert.strictEqual(player.queue.length, 0, 'Expected queue to be empty');
});

test('evictOld removes from buffered start, and never past currentTime - 1', async () => {
  const ctx = createContext();
  const SegmentPlayer = ctx.__exports.SegmentPlayer;

  let removeStart, removeEnd;
  const fake = createFakeMediaSource();
  fake.sb._removeCallback = (start, end) => {
    removeStart = start;
    removeEnd = end;
  };

  ctx.window.MediaSource = function() { return fake.ms; };
  ctx.MediaSource = { isTypeSupported: () => true };
  ctx.URL.createObjectURL = () => 'blob:fake';
  ctx.URL.revokeObjectURL = () => {};

  const video = {
    src: null,
    buffered: {
      length: 1,
      start: () => 0,
      end: () => 100
    },
    currentTime: 50,
    removeAttribute: () => {},
    load: () => {}
  };

  const player = new SegmentPlayer(video);
  player.sb = fake.sb;
  player.ms = fake.ms;
  fake.ms.readyState = 'open';

  await player.evictOld(30);

  // Should remove from buffered start (0) to min(100 - 30, 50 - 1) = min(70, 49) = 49
  assert.strictEqual(removeStart, 0, 'Expected removeStart to be buffered start');
  assert.strictEqual(removeEnd, 49, 'Expected removeEnd to be min(end - keepSecs, currentTime - 1)');
});

// normalizeFragments tests
function buildMoofWithTfhd(baseDataOffset) {
  // Build tfhd with flags 0x000039 (base-data-offset present)
  const tfhdBody = Buffer.alloc(28);
  tfhdBody.writeUInt32BE(0x000039, 0); // version/flags
  tfhdBody.writeUInt32BE(1, 4); // track_ID
  tfhdBody.writeBigUInt64BE(BigInt(baseDataOffset), 8); // base_data_offset (u64)
  tfhdBody.writeUInt32BE(11, 16); // sample_descriptions_offset (u32)
  tfhdBody.writeUInt32BE(22, 20); // default_sample_duration (u32)
  tfhdBody.writeUInt32BE(33, 24); // default_sample_size (u32)
  const tfhd = buildBox('tfhd', tfhdBody);

  // Build trun with flags 0x000305 (data-offset present) and data_offset 600
  const trunBody = Buffer.alloc(20);
  trunBody.writeUInt32BE(0x000305, 0); // version/flags with data-offset
  trunBody.writeUInt32BE(0, 4); // sample_count
  trunBody.writeInt32BE(600, 8); // data_offset
  trunBody.writeUInt32BE(0, 12); // first_sample_flags
  trunBody.writeUInt32BE(0, 16); // padding for simplicity
  const trun = buildBox('trun', trunBody);

  const traf = buildBox('traf', Buffer.concat([tfhd, trun]));
  return buildBox('moof', traf);
}

test('normalizeFragments: rewrites tfhd base-data-offset to moof-relative', () => {
  const ctx = createContext();
  const normalizeFragments = ctx.__exports.normalizeFragments;

  const moof = buildMoofWithTfhd(0); // base_data_offset = 0, will be corrected to moof.start
  const buf = Buffer.concat([moof]);

  // Verify preconditions
  assert.strictEqual(buf.readUInt32BE(4), 0x6d6f6f66, 'Expected moof box');

  const originalLength = buf.length;
  const result = Buffer.from(normalizeFragments(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length)));

  assert.strictEqual(result.length, originalLength, 'Buffer length should be unchanged');

  // tfhd is at offset 16 (after moof header + traf header)
  const tfhdStart = 16;
  const tfhdSize = result.readInt32BE(tfhdStart);
  // Original tfhd: 8 header + 28 body = 36. After removing 8 bytes: 36 - 8 = 28.
  assert.strictEqual(tfhdSize, 28, 'tfhd box size should be 8 smaller than original (36-8)');

  // tfhd flags should be updated to 0x020038
  const tfhdFlags = result.readUInt32BE(tfhdStart + 8);
  assert.strictEqual(tfhdFlags, 0x020038, 'base-data-offset should be cleared and default-base-is-moof set');

  // track_ID should be preserved (1)
  const trackId = result.readUInt32BE(tfhdStart + 12);
  assert.strictEqual(trackId, 1, 'track_ID should be preserved');

  // Sample values should be preserved (11, 22, 33) - they move down by 8 due to copyWithin
  // Original positions in body: +16 (11), +20 (22), +24 (33)
  // After copyWithin(body+8, body+16, body+end), they shift to: +8, +12, +16
  const defaultSampleDesc = result.readUInt32BE(tfhdStart + 8 + 8); // body starts at +8, then +8 after copyWithin
  const defaultSampleDur = result.readUInt32BE(tfhdStart + 8 + 12);
  const defaultSampleSize = result.readUInt32BE(tfhdStart + 8 + 16);
  assert.strictEqual(defaultSampleDesc, 11, 'default_sample_descriptions_offset should be preserved');
  assert.strictEqual(defaultSampleDur, 22, 'default_sample_duration should be preserved');
  assert.strictEqual(defaultSampleSize, 33, 'default_sample_size should be preserved');

  // After tfhd, there should be an 8-byte 'free' box (at offset 16 + 28 = 44)
  const freeStart = tfhdStart + tfhdSize;
  const freeSize = result.readUInt32BE(freeStart);
  assert.strictEqual(freeSize, 8, 'free box should be 8 bytes');
  const freeType = result.toString('ascii', freeStart + 4, freeStart + 8);
  assert.strictEqual(freeType, 'free', 'box type should be "free"');

  // trun should start at the same position (after moof header + traf header + tfhd + free)
  const trunStart = freeStart + 8;
  const trunType = result.toString('ascii', trunStart + 4, trunStart + 8);
  assert.strictEqual(trunType, 'trun', 'trun should follow the free box');

  // data_offset should still be 600 (no change because base was already 0)
  const dataOffset = result.readInt32BE(trunStart + 16);
  assert.strictEqual(dataOffset, 600, 'data_offset should still be 600');
});

test('normalizeFragments: keeps data_offset when base_data_offset is the moof start', () => {
  const ctx = createContext();
  const normalizeFragments = ctx.__exports.normalizeFragments;

  // Create a 100-byte 'free' box first, then moof at offset 100
  const preFree = buildBox('free', Buffer.alloc(92)); // 100 bytes total
  const moof = buildMoofWithTfhd(100); // base_data_offset = 100 (matches moof start, so no shift)

  const buf = Buffer.concat([preFree, moof]);
  const originalLength = buf.length;

  const result = Buffer.from(normalizeFragments(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length)));

  assert.strictEqual(result.length, originalLength, 'Buffer length should be unchanged');

  // Find trun (after preFree + moof header + traf header + tfhd + free)
  // preFree is 100 bytes, moof header 8, traf header 8, tfhd 28, free 8 = 152
  const trunStart = 100 + 8 + 8 + 28 + 8;
  const trunType = result.toString('ascii', trunStart + 4, trunStart + 8);
  assert.strictEqual(trunType, 'trun', 'trun should be at expected position');

  // data_offset should be corrected: original was 600, base was 100 (matches moof),
  // so shift = 0, data_offset should remain 600
  const dataOffset = result.readInt32BE(trunStart + 16);
  assert.strictEqual(dataOffset, 600, 'data_offset should remain 600');
});

test('normalizeFragments: adjusts data_offset when moof is not at start', () => {
  const ctx = createContext();
  const normalizeFragments = ctx.__exports.normalizeFragments;

  // Create moof with base_data_offset = 0, moof at offset 100, data_offset = 700
  const preFree = buildBox('free', Buffer.alloc(92)); // 100 bytes

  // Build tfhd with base_data_offset = 0
  const tfhdBody = Buffer.alloc(28);
  tfhdBody.writeUInt32BE(0x000039, 0); // version/flags
  tfhdBody.writeUInt32BE(1, 4); // track_ID
  tfhdBody.writeBigUInt64BE(BigInt(0), 8); // base_data_offset = 0
  tfhdBody.writeUInt32BE(11, 16);
  tfhdBody.writeUInt32BE(22, 20);
  tfhdBody.writeUInt32BE(33, 24);
  const tfhd = buildBox('tfhd', tfhdBody);

  // Build trun with data_offset = 700
  const trunBody = Buffer.alloc(20);
  trunBody.writeUInt32BE(0x000305, 0); // version/flags with data-offset
  trunBody.writeUInt32BE(0, 4); // sample_count
  trunBody.writeInt32BE(700, 8); // data_offset = 700
  trunBody.writeUInt32BE(0, 12);
  trunBody.writeUInt32BE(0, 16);
  const trun = buildBox('trun', trunBody);

  const traf = buildBox('traf', Buffer.concat([tfhd, trun]));
  const moof = buildBox('moof', traf);

  const buf = Buffer.concat([preFree, moof]);

  const result = Buffer.from(normalizeFragments(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length)));

  // Find trun: preFree(100) + moof header(8) + traf header(8) + tfhd(28) + free(8) = 152
  const trunStart = 100 + 8 + 8 + 28 + 8;

  // Absolute offset 700 is 600 bytes from the moof at 100.
  const dataOffset = result.readInt32BE(trunStart + 16);
  assert.strictEqual(dataOffset, 600, 'data_offset should become 600');
});

test('normalizeFragments: is idempotent', () => {
  const ctx = createContext();
  const normalizeFragments = ctx.__exports.normalizeFragments;

  const moof = buildMoofWithTfhd(0);
  const buf = Buffer.concat([moof]);

  const result1 = Buffer.from(normalizeFragments(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length)));
  const result2 = Buffer.from(normalizeFragments(result1.buffer.slice(result1.byteOffset, result1.byteOffset + result1.length)));

  assert.deepStrictEqual(result2, result1, 'Running twice should give same bytes as once');
});

test('normalizeFragments: does not throw on garbage or empty buffers', () => {
  const ctx = createContext();
  const normalizeFragments = ctx.__exports.normalizeFragments;

  const garbage = Buffer.from([0x00, 0x01, 0x02, 0x03, 0xFF]);
  const garbageCopy = Buffer.from(garbage);
  const result = Buffer.from(normalizeFragments(garbage.buffer.slice(garbage.byteOffset, garbage.byteOffset + garbage.length)));
  assert.deepStrictEqual(result, garbageCopy, 'garbage buffer should be unchanged');

  const empty = Buffer.alloc(0);
  normalizeFragments(empty.buffer.slice(empty.byteOffset, empty.byteOffset + empty.length));
  assert.strictEqual(empty.length, 0, 'empty buffer should remain empty');
});

test('goLive: does not seek when close to live edge', () => {
  const ctx = createContext();
  const LiveTile = ctx.__exports.LiveTile;

  const video = {
    currentTime: 12,
    buffered: {
      length: 1,
      start: () => 0,
      end: (i) => 24
    },
    play: () => Promise.resolve()
  };

  const tile = { video };
  LiveTile.prototype.goLive.call(tile);

  // end - currentTime = 24 - 12 = 12, which is <= LIVE_MAX_LAG_SEC (30)
  // and currentTime >= buffered.start(0), so no seek should happen
  assert.strictEqual(video.currentTime, 12, 'currentTime should remain 12');
});

test('goLive: seeks to end - LIVE_JOIN_SEC when joining or far behind', () => {
  const ctx = createContext();
  const LiveTile = ctx.__exports.LiveTile;

  const video = {
    currentTime: 0,
    buffered: {
      length: 1,
      start: () => 0,
      end: (i) => 84
    },
    play: () => Promise.resolve()
  };

  const tile = { video };
  LiveTile.prototype.goLive.call(tile);

  // end - currentTime = 84 - 0 = 84, which is > LIVE_MAX_LAG_SEC (30)
  // so it should seek to max(buffered.start(0), end - LIVE_JOIN_SEC) = max(0, 84 - 10) = 74
  assert.strictEqual(video.currentTime, 74, 'currentTime should seek to 74');
});
