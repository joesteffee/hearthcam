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
  const script = appSource + '\n__exports.mimeFromMp4 = mimeFromMp4;\n__exports.SegmentPlayer = SegmentPlayer;';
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