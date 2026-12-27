'use strict';

const { test } = require('node:test');
const assert = require('node:assert');
const path = require('node:path');

const HC = require(path.join(__dirname, '..', 'web', 'static', 'history-core.js'));

const DAY_MS = 86400000;

// Common test fixture: day starts at some epoch, with a few segments
const DAY_START = 1704067200000; // 2024-01-01T00:00:00Z
const SEGMENTS = [
  { start_ms: DAY_START + 1000, end_ms: DAY_START + 5000, path: 'seg1.mp4', bytes: 1000 },
  { start_ms: DAY_START + 6000, end_ms: DAY_START + 10000, path: 'seg2.mp4', bytes: 1200 },
  { start_ms: DAY_START + 20000, end_ms: DAY_START + 25000, path: 'seg3.mp4', bytes: 800 },
];

test('msToX: converts epoch ms to x coordinate', () => {
  const view = { from: DAY_START, to: DAY_START + DAY_MS };
  const width = 1000;

  // Start of day
  assert.strictEqual(HC.msToX(view, width, DAY_START), 0);

  // End of day
  assert.strictEqual(HC.msToX(view, width, DAY_START + DAY_MS), 1000);

  // Middle of day
  assert.strictEqual(HC.msToX(view, width, DAY_START + DAY_MS / 2), 500);

  // 25% through
  assert.strictEqual(HC.msToX(view, width, DAY_START + DAY_MS * 0.25), 250);
});

test('msToX: clamps to 0..width', () => {
  const view = { from: DAY_START, to: DAY_START + DAY_MS };
  const width = 1000;

  // Before day
  assert.strictEqual(HC.msToX(view, width, DAY_START - 1000), 0);

  // After day
  assert.strictEqual(HC.msToX(view, width, DAY_START + DAY_MS + 1000), 1000);
});

test('xToMs: converts x coordinate to epoch ms', () => {
  const view = { from: DAY_START, to: DAY_START + DAY_MS };
  const width = 1000;

  // x=0 should be day start
  assert.strictEqual(HC.xToMs(view, width, 0), DAY_START);

  // x=width should be day end
  assert.strictEqual(HC.xToMs(view, width, 1000), DAY_START + DAY_MS);

  // x=500 should be middle
  assert.strictEqual(HC.xToMs(view, width, 500), DAY_START + DAY_MS / 2);
});

test('xToMs: clamps x to 0..width', () => {
  const view = { from: DAY_START, to: DAY_START + DAY_MS };
  const width = 1000;

  // Negative x
  assert.strictEqual(HC.xToMs(view, width, -100), DAY_START);

  // x > width
  assert.strictEqual(HC.xToMs(view, width, 1100), DAY_START + DAY_MS);
});

test('zoom: keeps anchorMs at the same x position', () => {
  const day = DAY_START;
  // Start with a span of 120000ms, zoom in by factor 0.5 to get 60000ms (minimum)
  const view = { from: DAY_START + 10000, to: DAY_START + 130000 }; // 120000ms span
  const width = 1000;
  const anchorMs = DAY_START + 70000; // middle of view

  const anchorX = HC.msToX(view, width, anchorMs); // should be 500

  // Zoom in by 2x (factor 0.5)
  const zoomed = HC.zoom(view, anchorMs, 0.5, day);
  const zoomedSpan = zoomed.to - zoomed.from;

  // Span should be 60000 (half of 120000, and at the minimum)
  assert.ok(Math.abs(zoomedSpan - 60000) < 0.01, `Expected span ~60000, got ${zoomedSpan}`);

  // Anchor should still be at same x
  const newAnchorX = HC.msToX(zoomed, width, anchorMs);
  assert.ok(Math.abs(newAnchorX - anchorX) < 0.01, `Expected anchor at x=${anchorX}, got ${newAnchorX}`);
});

test('zoom: clamps span to [60000, DAY_MS]', () => {
  const day = DAY_START;
  const view = { from: DAY_START + 10000, to: DAY_START + 20000 };
  const anchorMs = DAY_START + 15000;

  // Try to zoom in too much (span would be < 60000)
  const zoomedIn = HC.zoom(view, anchorMs, 0.001, day);
  assert.ok(zoomedIn.to - zoomedIn.from >= 60000, 'Span should not go below 60000');

  // Try to zoom out too much (span would be > DAY_MS)
  const zoomedOut = HC.zoom(view, anchorMs, 100000, day);
  assert.ok(zoomedOut.to - zoomedOut.from <= DAY_MS, 'Span should not exceed DAY_MS');
});

test('zoom: clamps result inside day', () => {
  const day = DAY_START;
  const view = { from: DAY_START, to: DAY_START + 3600000 }; // first hour
  const anchorMs = DAY_START; // at day start

  // Zoom out: should clamp to day bounds
  const zoomed = HC.zoom(view, anchorMs, 10, day);
  assert.ok(zoomed.from >= day, 'View should not start before day');
  assert.ok(zoomed.to <= day + DAY_MS, 'View should not end after day');
});

test('pan: shifts view by deltaMs keeping span', () => {
  const day = DAY_START;
  const view = { from: DAY_START + 10000, to: DAY_START + 20000 };
  const span = view.to - view.from;

  const panned = HC.pan(view, 5000, day);
  assert.strictEqual(panned.from, DAY_START + 15000);
  assert.strictEqual(panned.to, DAY_START + 25000);
  assert.strictEqual(panned.to - panned.from, span);
});

test('pan: clamps to day bounds', () => {
  const day = DAY_START;
  const view = { from: DAY_START, to: DAY_START + 3600000 };
  const span = view.to - view.from;

  // Pan left (negative delta)
  const pannedLeft = HC.pan(view, -5000, day);
  assert.strictEqual(pannedLeft.from, day, 'Should clamp to day start');
  assert.strictEqual(pannedLeft.to - pannedLeft.from, span);

  // Pan right (positive delta)
  const view2 = { from: day + DAY_MS - 3600000, to: day + DAY_MS };
  const pannedRight = HC.pan(view2, 5000, day);
  assert.strictEqual(pannedRight.to, day + DAY_MS, 'Should clamp to day end');
  assert.strictEqual(pannedRight.from - pannedRight.to, -span);
});

test('indexAt: finds segment containing ms', () => {
  const idx = HC.indexAt(SEGMENTS, DAY_START + 3000);
  assert.strictEqual(idx, 0, 'Should find first segment');

  const idx2 = HC.indexAt(SEGMENTS, DAY_START + 7000);
  assert.strictEqual(idx2, 1, 'Should find second segment');
});

test('indexAt: returns index of next segment when in gap', () => {
  // In gap between seg1 and seg2
  const idx = HC.indexAt(SEGMENTS, DAY_START + 5500);
  assert.strictEqual(idx, 1, 'Should return index of next segment');
});

test('indexAt: returns -1 for empty segments', () => {
  const idx = HC.indexAt([], DAY_START);
  assert.strictEqual(idx, -1);
});

test('indexAt: returns -1 for ms after all segments', () => {
  const idx = HC.indexAt(SEGMENTS, DAY_START + 30000);
  assert.strictEqual(idx, -1);
});

test('ranges: merges contiguous segments', () => {
  const segments = [
    { start_ms: 1000, end_ms: 5000 },
    { start_ms: 5000, end_ms: 10000 }, // contiguous
    { start_ms: 10000, end_ms: 15000 }, // contiguous
  ];
  const merged = HC.ranges(segments, 0);
  assert.strictEqual(merged.length, 1);
  assert.strictEqual(merged[0].start, 1000);
  assert.strictEqual(merged[0].end, 15000);
});

test('ranges: respects gap threshold', () => {
  const segments = [
    { start_ms: 1000, end_ms: 5000 },
    { start_ms: 6000, end_ms: 10000 }, // 1000ms gap
    { start_ms: 15000, end_ms: 20000 }, // 5000ms gap
  ];

  // With gapMs=2000, first two should merge, third separate
  const merged = HC.ranges(segments, 2000);
  assert.strictEqual(merged.length, 2);
  assert.strictEqual(merged[0].start, 1000);
  assert.strictEqual(merged[0].end, 10000);
  assert.strictEqual(merged[1].start, 15000);
  assert.strictEqual(merged[1].end, 20000);
});

test('ranges: handles empty segments', () => {
  const merged = HC.ranges([], 2000);
  assert.deepStrictEqual(merged, []);
});

test('tickStep: chooses step with at least 70px between ticks', () => {
  const width = 1000;

  // Narrow span: should use small step
  const step1 = HC.tickStep(60000, width); // 1 minute
  assert.ok(step1 >= 1000, `Expected step >= 1000ms, got ${step1}`);
  const ticks1 = 60000 / step1;
  const pxPerTick1 = width / ticks1;
  assert.ok(pxPerTick1 >= 70, `Expected >= 70px per tick, got ${pxPerTick1}`);

  // Wide span: should use larger step
  const step2 = HC.tickStep(DAY_MS, width);
  const ticks2 = DAY_MS / step2;
  const pxPerTick2 = width / ticks2;
  assert.ok(pxPerTick2 >= 70, `Expected >= 70px per tick, got ${pxPerTick2}`);
});

test('prevRange: finds previous range start', () => {
  const ranges = [
    { start: 1000, end: 5000 },
    { start: 10000, end: 15000 },
    { start: 20000, end: 25000 },
  ];

  // Query in middle of second range
  const prev1 = HC.prevRange(ranges, 12000);
  assert.strictEqual(prev1, 1000, 'Should return first range start');

  // Query after third range
  const prev2 = HC.prevRange(ranges, 30000);
  assert.strictEqual(prev2, 20000, 'Should return third range start');
});

test('prevRange: returns null when no previous range', () => {
  const ranges = [
    { start: 10000, end: 15000 },
    { start: 20000, end: 25000 },
  ];

  // Query before first range
  const prev = HC.prevRange(ranges, 5000);
  assert.strictEqual(prev, null);
});

test('prevRange: returns null for empty ranges', () => {
  const prev = HC.prevRange([], 1000);
  assert.strictEqual(prev, null);
});

test('nextRange: finds next range start', () => {
  const ranges = [
    { start: 1000, end: 5000 },
    { start: 10000, end: 15000 },
    { start: 20000, end: 25000 },
  ];

  // Query before second range
  const next1 = HC.nextRange(ranges, 7000);
  assert.strictEqual(next1, 10000, 'Should return second range start');

  // Query in middle of second range
  const next2 = HC.nextRange(ranges, 12000);
  assert.strictEqual(next2, 20000, 'Should return third range start');
});

test('nextRange: returns null when no next range', () => {
  const ranges = [
    { start: 1000, end: 5000 },
    { start: 10000, end: 15000 },
  ];

  // Query after last range
  const next = HC.nextRange(ranges, 20000);
  assert.strictEqual(next, null);
});

test('nextRange: returns null for empty ranges', () => {
  const next = HC.nextRange([], 1000);
  assert.strictEqual(next, null);
});

test('wallFromMedia: converts media time to wall-clock ms', () => {
  const map = [
    { startMs: 1000, endMs: 5000, mediaStart: 0, mediaEnd: 4 },
    { startMs: 10000, endMs: 15000, mediaStart: 10, mediaEnd: 15 },
  ];

  // Start of first entry
  const t1 = HC.wallFromMedia(map, 0);
  assert.strictEqual(t1, 1000);

  // Middle of first entry
  const t2 = HC.wallFromMedia(map, 2);
  assert.strictEqual(t2, 3000);

  // Start of second entry
  const t3 = HC.wallFromMedia(map, 10);
  assert.strictEqual(t3, 10000);
});

test('wallFromMedia: returns null when outside all entries', () => {
  const map = [
    { startMs: 1000, endMs: 5000, mediaStart: 0, mediaEnd: 4 },
    { startMs: 10000, endMs: 15000, mediaStart: 10, mediaEnd: 15 },
  ];

  // Before first entry
  const t1 = HC.wallFromMedia(map, -1);
  assert.strictEqual(t1, null);

  // Between entries
  const t2 = HC.wallFromMedia(map, 6);
  assert.strictEqual(t2, null);

  // After last entry
  const t3 = HC.wallFromMedia(map, 20);
  assert.strictEqual(t3, null);
});

test('wallFromMedia: returns null for empty map', () => {
  const t = HC.wallFromMedia([], 0);
  assert.strictEqual(t, null);
});

test('mediaFromWall: converts wall-clock ms to media time', () => {
  const map = [
    { startMs: 1000, endMs: 5000, mediaStart: 0, mediaEnd: 4 },
    { startMs: 10000, endMs: 15000, mediaStart: 10, mediaEnd: 15 },
  ];

  // Start of first entry
  const t1 = HC.mediaFromWall(map, 1000);
  assert.strictEqual(t1, 0);

  // Middle of first entry
  const t2 = HC.mediaFromWall(map, 3000);
  assert.strictEqual(t2, 2);

  // Start of second entry
  const t3 = HC.mediaFromWall(map, 10000);
  assert.strictEqual(t3, 10);
});

test('mediaFromWall: returns null when outside all entries', () => {
  const map = [
    { startMs: 1000, endMs: 5000, mediaStart: 0, mediaEnd: 4 },
    { startMs: 10000, endMs: 15000, mediaStart: 10, mediaEnd: 15 },
  ];

  // Before first entry
  const t1 = HC.mediaFromWall(map, 500);
  assert.strictEqual(t1, null);

  // Between entries
  const t2 = HC.mediaFromWall(map, 7000);
  assert.strictEqual(t2, null);

  // After last entry
  const t3 = HC.mediaFromWall(map, 20000);
  assert.strictEqual(t3, null);
});

test('mediaFromWall: returns null for empty map', () => {
  const t = HC.mediaFromWall([], 1000);
  assert.strictEqual(t, null);
});

test('integration: zoom and pan work together', () => {
  const day = DAY_START;
  let view = { from: DAY_START, to: DAY_START + DAY_MS };

  // Zoom in around middle
  const anchor = DAY_START + DAY_MS / 2;
  view = HC.zoom(view, anchor, 0.5, day);

  // Pan right
  view = HC.pan(view, 10000, day);

  // Should still be inside day
  assert.ok(view.from >= day);
  assert.ok(view.to <= day + DAY_MS);
  assert.ok(view.to > view.from);
});