/* Pure core logic for the history page.
 * Loadable as a plain browser script or via module.exports in Node.
 */

const HistoryCore = {
  DAY_MS: 86400000,
  MIN_SPAN_MS: 60000,

  /**
   * Convert epoch ms to x-coordinate within a view.
   * @param {Object} view - { from, to } in epoch ms
   * @param {number} width - pixel width of the view
   * @param {number} ms - epoch ms
   * @returns {number} x coordinate (0..width)
   */
  msToX(view, width, ms) {
    const span = view.to - view.from;
    if (span <= 0) return 0;
    return Math.max(0, Math.min(width, ((ms - view.from) / span) * width));
  },

  /**
   * Convert x-coordinate to epoch ms within a view.
   * @param {Object} view - { from, to } in epoch ms
   * @param {number} width - pixel width of the view
   * @param {number} x - x coordinate (clamped to 0..width)
   * @returns {number} epoch ms
   */
  xToMs(view, width, x) {
    const span = view.to - view.from;
    const clampedX = Math.max(0, Math.min(width, x));
    return view.from + (clampedX / width) * span;
  },

  /**
   * Zoom a view while keeping anchorMs at the same x position.
   * New span is clamped to [MIN_SPAN_MS, DAY_MS].
   * Result is clamped to stay inside the day.
   * @param {Object} view - { from, to } in epoch ms
   * @param {number} anchorMs - epoch ms to keep stationary
   * @param {number} factor - zoom factor (>1 zoom out, <1 zoom in)
   * @param {number} day - day start epoch ms
   * @returns {Object} new { from, to } view
   */
  zoom(view, anchorMs, factor, day) {
    const span = view.to - view.from;
    let newSpan = span * factor;
    newSpan = Math.max(this.MIN_SPAN_MS, Math.min(this.DAY_MS, newSpan));

    // Position of anchor within view (0..1)
    const anchorRatio = (anchorMs - view.from) / span;

    let newFrom = anchorMs - anchorRatio * newSpan;
    let newTo = newFrom + newSpan;

    // Clamp to day bounds
    if (newFrom < day) {
      newFrom = day;
      newTo = day + newSpan;
    }
    if (newTo > day + this.DAY_MS) {
      newTo = day + this.DAY_MS;
      newFrom = newTo - newSpan;
    }

    return { from: newFrom, to: newTo };
  },

  /**
   * Pan a view by deltaMs while keeping span constant.
   * Result is clamped to stay inside the day.
   * @param {Object} view - { from, to } in epoch ms
   * @param {number} deltaMs - ms to pan (positive = right, negative = left)
   * @param {number} day - day start epoch ms
   * @returns {Object} new { from, to } view
   */
  pan(view, deltaMs, day) {
    const span = view.to - view.from;
    let newFrom = view.from + deltaMs;
    let newTo = newFrom + span;

    // Clamp to day bounds
    if (newFrom < day) {
      newFrom = day;
      newTo = day + span;
    }
    if (newTo > day + this.DAY_MS) {
      newTo = day + this.DAY_MS;
      newFrom = newTo - span;
    }

    return { from: newFrom, to: newTo };
  },

  /**
   * Binary search for segment index at given time.
   * Returns index of segment containing ms, or index of first segment
   * starting after ms, or -1 if no segments.
   * @param {Array} segments - array of { start_ms, end_ms, ... } sorted by start_ms
   * @param {number} ms - epoch ms
   * @returns {number} segment index or -1
   */
  indexAt(segments, ms) {
    if (!segments || segments.length === 0) return -1;

    let lo = 0;
    let hi = segments.length - 1;

    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2);
      const seg = segments[mid];

      if (ms < seg.start_ms) {
        hi = mid - 1;
      } else if (ms >= seg.end_ms) {
        lo = mid + 1;
      } else {
        return mid; // Found segment containing ms
      }
    }

    // Not found inside any segment; return index of first segment starting after ms
    if (lo < segments.length) return lo;
    return -1;
  },

  /**
   * Merge segments into contiguous ranges.
   * @param {Array} segments - array of { start_ms, end_ms } sorted by start_ms
   * @param {number} gapMs - maximum gap to consider contiguous (default 2000)
   * @returns {Array} merged ranges [{ start, end }]
   */
  ranges(segments, gapMs = 2000) {
    if (!segments || segments.length === 0) return [];

    const result = [];
    let current = { start: segments[0].start_ms, end: segments[0].end_ms };

    for (let i = 1; i < segments.length; i++) {
      const seg = segments[i];
      if (seg.start_ms <= current.end + gapMs) {
        current.end = Math.max(current.end, seg.end_ms);
      } else {
        result.push(current);
        current = { start: seg.start_ms, end: seg.end_ms };
      }
    }
    result.push(current);

    return result;
  },

  /**
   * Choose a tick step that gives at least 70px between ticks.
   * @param {number} spanMs - span of the view in ms
   * @param {number} width - pixel width
   * @returns {number} tick step in ms
   */
  tickStep(spanMs, width) {
    const steps = [1000, 5000, 10000, 30000, 60000, 300000, 600000, 1800000, 3600000, 7200000, 10800000, 21600000];
    const minPx = 70;

    for (const step of steps) {
      const ticks = spanMs / step;
      const pxPerTick = width / ticks;
      if (pxPerTick >= minPx) return step;
    }

    return steps[steps.length - 1];
  },

  /**
   * Get the start time of the previous recorded range before ms.
   * @param {Array} ranges - array of { start, end } sorted by start
   * @param {number} ms - epoch ms
   * @returns {number|null} start time or null if none
   */
  prevRange(ranges, ms) {
    if (!ranges || ranges.length === 0) return null;

    for (let i = ranges.length - 1; i >= 0; i--) {
      if (ranges[i].end < ms) {
        return ranges[i].start;
      }
    }

    return null;
  },

  /**
   * Get the start time of the next recorded range after ms.
   * @param {Array} ranges - array of { start, end } sorted by start
   * @param {number} ms - epoch ms
   * @returns {number|null} start time or null if none
   */
  nextRange(ranges, ms) {
    if (!ranges || ranges.length === 0) return null;

    for (const range of ranges) {
      if (range.start > ms) {
        return range.start;
      }
    }

    return null;
  },

  /**
   * Convert media time to wall-clock time using a time map.
   * @param {Array} map - array of { startMs, endMs, mediaStart, mediaEnd } in append order
   * @param {number} mediaT - media time in seconds
   * @returns {number|null} wall-clock epoch ms or null if outside all entries
   */
  wallFromMedia(map, mediaT) {
    if (!map || map.length === 0) return null;

    for (const entry of map) {
      if (mediaT >= entry.mediaStart && mediaT <= entry.mediaEnd) {
        // Linear interpolation
        const mediaRange = entry.mediaEnd - entry.mediaStart;
        if (mediaRange <= 0) return entry.startMs;
        const ratio = (mediaT - entry.mediaStart) / mediaRange;
        return entry.startMs + ratio * (entry.endMs - entry.startMs);
      }
    }

    return null;
  },

  /**
   * Convert wall-clock time to media time using a time map.
   * @param {Array} map - array of { startMs, endMs, mediaStart, mediaEnd } in append order
   * @param {number} ms - wall-clock epoch ms
   * @returns {number|null} media time in seconds or null if outside all entries
   */
  mediaFromWall(map, ms) {
    if (!map || map.length === 0) return null;

    for (const entry of map) {
      if (ms >= entry.startMs && ms <= entry.endMs) {
        // Linear interpolation
        const wallRange = entry.endMs - entry.startMs;
        if (wallRange <= 0) return entry.mediaStart;
        const ratio = (ms - entry.startMs) / wallRange;
        return entry.mediaStart + ratio * (entry.mediaEnd - entry.mediaStart);
      }
    }

    return null;
  }
};

if (typeof module !== 'undefined') {
  module.exports = HistoryCore;
}