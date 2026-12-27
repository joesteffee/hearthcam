'use strict';
/* Hearthcam web UI — vanilla JS, no frameworks, no CDN.
 * Pages are dispatched on <body data-page="...">: live | history | status | login.
 * Backend contract (src/web.rs):
 *   GET /api/cameras                              → [{name, tiers:[{tier,h265}]}]
 *   GET /api/cameras/{cam}/{tier}/segments?from=&to=  (ms epoch) → [{start_ms,end_ms,path,bytes}]
 *   GET /api/cameras/{cam}/{tier}/live/playlist   → ~6 most recent segments (same shape)
 *   GET /segments/{path}                          → segment bytes (video/mp4)
 *   GET /api/cameras/{cam}/{tier}/download?from=&to=[&remux=1]
 *   GET /api/status                               → {now_ms, db:{segments,total_bytes}, disk:{...}|null, cameras:[...]}
 * Auth: cookie session; every POST needs header X-Hearthcam: 1 (CSRF).
 */

/* ------------------------------------------------------------------ helpers */

const HC = {
  sleep: (ms) => new Promise((res) => setTimeout(res, ms)),

  async api(url, opts = {}) {
    const o = { credentials: 'same-origin', ...opts };
    if (o.method && o.method !== 'GET') {
      o.headers = Object.assign({ 'X-Hearthcam': '1' }, o.headers || {});
    }
    const r = await fetch(url, o);
    if (r.status === 401) { location.href = '/login'; throw new Error('unauthenticated'); }
    if (!r.ok) {
      let msg = '';
      try { msg = (await r.text()).slice(0, 300); } catch (_) { /* ignore */ }
      throw new Error(msg || ('HTTP ' + r.status));
    }
    return r;
  },

  async json(url, opts) { return (await HC.api(url, opts)).json(); },

  fmtBytes(n) {
    if (n == null) return '—';
    const u = ['B', 'KB', 'MB', 'GB', 'TB'];
    let v = n, i = 0;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
  },

  fmtAge(ms) {
    if (ms == null) return 'never';
    const s = Math.max(0, Math.round(ms / 1000));
    if (s < 60) return `${s}s ago`;
    const m = Math.floor(s / 60);
    if (m < 60) return `${m}m ${s % 60}s ago`;
    const h = Math.floor(m / 60);
    if (h < 48) return `${h}h ${m % 60}m ago`;
    return `${Math.floor(h / 24)}d ago`;
  },

  fmtClock(ms) { return new Date(ms).toLocaleTimeString(); },
  fmtDateTime(ms) { return new Date(ms).toLocaleString(); },
  todayStr() {
    const d = new Date();
    const p = (x) => String(x).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
  },
};

/* The declared MSE type must match the tracks in the segment, or the browser
 * rejects the append (some cameras have no audio, some are H.265). */
function mimeFromMp4(buffer) {
  try {
    const data = new DataView(buffer);

    const hex2 = (b) => b.toString(16).padStart(2, '0').toUpperCase();

    const readU32 = (off) => data.getUint32(off, false);

    const readFourCC = (off) =>
      String.fromCharCode(data.getUint8(off), data.getUint8(off + 1), data.getUint8(off + 2), data.getUint8(off + 3));

    function walkBoxes(start, end, visitor) {
      let pos = start;
      while (pos < end) {
        if (pos + 8 > end) throw new Error('truncated box header');
        const rawSize = readU32(pos);
        const type = readFourCC(pos + 4);
        let size = rawSize;
        let headerLen = 8;

        if (rawSize === 1) {
          if (pos + 16 > end) throw new Error('truncated 64-bit size header');
          size = Number(data.getBigUint64(pos + 8, false));
          headerLen = 16;
        } else if (rawSize === 0) {
          size = end - pos;
        }

        if (size < headerLen || pos + size > end) throw new Error('invalid box size');

        if (visitor(type, pos + headerLen, pos + size) === true) return;
        pos += size;
      }
    }

    function parseAvcC(fourcc, body, bodyEnd) {
      if (body + 4 > bodyEnd) return null;
      const b1 = data.getUint8(body + 1);
      const b2 = data.getUint8(body + 2);
      const b3 = data.getUint8(body + 3);
      return `${fourcc}.${hex2(b1)}${hex2(b2)}${hex2(b3)}`;
    }

    function parseHvcC(fourcc, body, bodyEnd) {
      if (body + 13 > bodyEnd) return null;
      const profileByte = data.getUint8(body + 1);
      const profile_space = (profileByte >> 6) & 0x03;
      const tier = (profileByte >> 5) & 0x01;
      const profile_idc = profileByte & 0x1f;

      const compat = data.getUint32(body + 2, false);

      let compatStr = '';
      let r = 0;
      for (let i = 0; i < 32; i++) {
        r = ((r * 2) + ((compat >>> i) & 1));
      }
      compatStr = r.toString(16).toUpperCase();

      const level_idc = data.getUint8(body + 12);

      let result = `${fourcc}.${['', 'A', 'B', 'C'][profile_space]}${profile_idc}.${compatStr}.${tier ? 'H' : 'L'}${level_idc}`;

      let constraintBytes = [];
      for (let i = 0; i < 6; i++) {
        constraintBytes.push(data.getUint8(body + 6 + i));
      }
      while (constraintBytes.length > 0 && constraintBytes[constraintBytes.length - 1] === 0) {
        constraintBytes.pop();
      }
      for (const c of constraintBytes) {
        result += '.' + hex2(c);
      }

      return result;
    }

    function parseEsds(body, bodyEnd) {
      if (body + 4 >= bodyEnd) return null;
      let pos = body + 4;
      let audioObjectType = null;

      function readVarint() {
        let val = 0;
        for (let i = 0; i < 4; i++) {
          if (pos >= bodyEnd) return null;
          const b = data.getUint8(pos++);
          val = (val << 7) | (b & 0x7f);
          if ((b & 0x80) === 0) break;
        }
        return val;
      }

      while (pos < bodyEnd) {
        if (pos >= bodyEnd) return null;
        const tag = data.getUint8(pos++);
        const len = readVarint();
        if (len === null || len < 0 || pos + len > bodyEnd) return null;

        if (tag === 0x03) {
          // Descriptors: skip 3 bytes (2 id + 1 flags), then optional fields
          if (pos + 3 > bodyEnd) return null;
          const flags = data.getUint8(pos + 2);
          pos += 3;
          if (flags & 0x80) {
            if (pos + 2 > bodyEnd) return null;
            pos += 2;
          }
          if (flags & 0x40) {
            if (pos >= bodyEnd) return null;
            pos += 1 + data.getUint8(pos);
          }
          if (flags & 0x20) {
            if (pos + 2 > bodyEnd) return null;
            pos += 2;
          }
          continue;
        } else if (tag === 0x04) {
          if (pos >= bodyEnd) return null;
          pos += 13;
          continue;
        } else if (tag === 0x05) {
          if (pos >= bodyEnd) return null;
          audioObjectType = data.getUint8(pos) >> 3;
          return 'mp4a.40.' + audioObjectType;
        } else {
          pos += len;
        }
      }

      return audioObjectType != null ? 'mp4a.40.' + audioObjectType : null;
    }

    let videoCodec = null;
    let audioCodec = null;
    let moovHandled = false;

    walkBoxes(0, data.byteLength, (type, body, end) => {
      if (type !== 'moov' || moovHandled) return;
      walkBoxes(body, end, (t2, b2, e2) => {
        if (t2 !== 'trak') return;

        walkBoxes(b2, e2, (t3, b3, e3) => {
          if (t3 !== 'mdia') return;
          walkBoxes(b3, e3, (t4, b4, e4) => {
            if (t4 !== 'minf') return;
            walkBoxes(b4, e4, (t5, b5, e5) => {
              if (t5 !== 'stbl') return;
              walkBoxes(b5, e5, (t6, b6, e6) => {
                if (t6 !== 'stsd' || b6 + 8 > e6) return;

                const count = readU32(b6 + 4);
                let p = b6 + 8;
                for (let i = 0; i < count && p < e6; i++) {
                  if (p + 8 > e6) throw new Error('bad sample entry');
                  const rawSize = readU32(p);
                  const sampleType = readFourCC(p + 4);
                  let size = rawSize;
                  let headerLen = 8;

                  if (rawSize === 1) {
                    if (p + 16 > e6) throw new Error('bad sample entry');
                    size = Number(data.getBigUint64(p + 8, false));
                    headerLen = 16;
                    if (size < 16 || p + size > e6) throw new Error('bad sample entry');
                  } else if (rawSize === 0) {
                    size = e6 - p;
                  }

                  if (size < headerLen || p + size > e6) throw new Error('bad sample entry');

                  const childrenEnd = p + size;

                  if (['avc1', 'avc3', 'hev1', 'hvc1'].indexOf(sampleType) >= 0) {
                    const childrenStart = p + headerLen + 78;
                    if (childrenStart <= childrenEnd) {
                      walkBoxes(childrenStart, childrenEnd, (ct, cb, ce) => {
                        if (ct === 'avcC') videoCodec = parseAvcC(sampleType, cb, ce);
                        else if (ct === 'hvcC') videoCodec = parseHvcC(sampleType, cb, ce);
                      });
                    }
                  } else if (sampleType === 'mp4a') {
                    const childrenStart = p + headerLen + 28;
                    if (childrenStart <= childrenEnd) {
                      walkBoxes(childrenStart, childrenEnd, (ct, cb, ce) => {
                        if (ct !== 'esds') return;
                        const codec = parseEsds(cb, ce);
                        if (codec === null) throw new Error('unreadable audio codec');
                        audioCodec = codec;
                      });
                    }
                    if (audioCodec === null) throw new Error('unreadable audio codec');
                  }

                  p += size;
                }
              });
            });
          });
        });
      });
      moovHandled = true;
      return true;
    });

    if (!videoCodec) return null;

    const codecs = [videoCodec];
    if (audioCodec) codecs.push(audioCodec);

    return `video/mp4;codecs="${codecs.join(',')}"`;
  } catch (e) {
    return null;
  }
}

/* MSE rejects fragments that use tfhd base-data-offset (what FFmpeg writes
 * without default_base_moof). Rewrite them in place to moof-relative
 * addressing: the 8-byte field becomes a trailing 'free' box, so no other
 * offset moves. Returns the same buffer. */
function normalizeFragments(buffer) {
  const d = new DataView(buffer);
  const u8 = new Uint8Array(buffer);
  const boxes = (start, end) => {
    const out = [];
    let p = start;
    while (p + 8 <= end) {
      let size = d.getUint32(p);
      let head = 8;
      if (size === 1) {
        if (p + 16 > end) break;
        size = Number(d.getBigUint64(p + 8));
        head = 16;
      } else if (size === 0) size = end - p;
      if (size < head || p + size > end) break;
      out.push({ type: d.getUint32(p + 4), start: p, body: p + head, end: p + size });
      p += size;
    }
    return out;
  };
  const MOOF = 0x6d6f6f66, TRAF = 0x74726166, TFHD = 0x74666864, TRUN = 0x7472756e, FREE = 0x66726565;
  for (const moof of boxes(0, buffer.byteLength)) {
    if (moof.type !== MOOF) continue;
    for (const traf of boxes(moof.body, moof.end)) {
      if (traf.type !== TRAF) continue;
      const kids = boxes(traf.body, traf.end);
      const tfhd = kids.find((k) => k.type === TFHD);
      if (!tfhd || tfhd.body - tfhd.start !== 8 || tfhd.end - tfhd.body < 16) continue;
      const flags = d.getUint32(tfhd.body);
      if (!(flags & 1)) continue;
      const shift = Number(d.getBigUint64(tfhd.body + 8)) - moof.start;
      const truns = kids.filter((k) => k.type === TRUN);
      // Without a data offset in every run there is no field to correct.
      if (shift !== 0 && !truns.every((t) => d.getUint32(t.body) & 1)) continue;
      if (shift !== 0) for (const t of truns) d.setInt32(t.body + 8, d.getInt32(t.body + 8) + shift);
      d.setUint32(tfhd.body, (flags & ~1) | 0x020000);
      u8.copyWithin(tfhd.body + 8, tfhd.body + 16, tfhd.end);
      d.setUint32(tfhd.start, tfhd.end - tfhd.start - 8);
      d.setUint32(tfhd.end - 8, 8);
      d.setUint32(tfhd.end - 4, FREE);
    }
  }
  return buffer;
}
/* ------------------------------------------------------- MSE segment player */

/* Serializes ArrayBuffer appends into one SourceBuffer (appendBuffer must not
 * overlap). Uses SourceBuffer mode 'sequence' so self-contained MP4 segments
 * with independent timestamps play back-to-back. */
class SegmentPlayer {
  constructor(video) {
    this.video = video;
    this.ms = null;
    this.sb = null;
    this.queue = [];
    this.busy = false;
    this.objectUrl = null;
    this.mime = null;
    this.error = null;
    this.gen = 0;
  }

  async open(mime) {
    this.reset();
    const gen = this.gen;
    if (!window.MediaSource) throw new Error('This browser cannot play MP4/MSE video');
    if (!MediaSource.isTypeSupported(mime)) throw new Error('This browser cannot play ' + mime);
    this.mime = mime;
    this.ms = new MediaSource();
    this.objectUrl = URL.createObjectURL(this.ms);
    this.video.src = this.objectUrl;
    try {
      await new Promise((res, rej) => {
        this.ms.addEventListener('sourceopen', res, { once: true });
        this.ms.addEventListener('error', () => rej(new Error('MediaSource error')), { once: true });
      });
    } catch (e) {
      if (this.gen !== gen) throw new Error('player was reset');
      this.reset();
      throw e;
    }
    if (this.gen !== gen) throw new Error('player was reset');
    try {
      this.sb = this.ms.addSourceBuffer(mime);
      this.sb.mode = 'sequence';
    } catch (e) {
      if (this.gen !== gen) throw new Error('player was reset');
      this.reset();
      throw e;
    }
  }

  get ready() { return this.sb && this.ms && this.ms.readyState === 'open'; }

  async push(buffer) {
    normalizeFragments(buffer);
    const mime = mimeFromMp4(buffer);
    if (mime === null) throw new Error('Unrecognised video segment');
    if (this.error) throw this.error;
    if (!this.ms) await this.open(mime);
    this.queue.push({ buffer, mime });
    this.pump();
  }

  async pump() {
    if (this.busy) return;
    this.busy = true;
    const gen = this.gen;

    while (this.queue.length > 0 && this.ready && !this.error && this.gen === gen) {
      const item = this.queue[0];

      if (item.mime !== this.mime) {
        if (!MediaSource.isTypeSupported(item.mime)) {
          this.fail(new Error('Browser cannot play ' + item.mime));
          break;
        }
        if (!this.sb || !this.sb.changeType) {
          this.fail(new Error('SourceBuffer cannot change type'));
          break;
        }
        try {
          this.sb.changeType(item.mime);
        } catch (e) {
          this.fail(e);
          break;
        }
        this.mime = item.mime;
        if (this.gen !== gen) return;
      }

      let attempts = 0;
      while (attempts < 3) {
        try {
          await this.append(item.buffer);
          if (this.gen !== gen) return;
          this.queue.shift();
          break;
        } catch (e) {
          if (this.gen !== gen) return;
          if (e.name === 'QuotaExceededError' || e.code === 22) {
            attempts++;
            if (attempts === 1) await this.evictOld(30);
            else if (attempts === 2) await this.evictOld(15);
            else if (attempts === 3) await this.evictOld(5);
            if (this.gen !== gen) return;
            if (attempts === 3) {
              try {
                await this.append(item.buffer);
                if (this.gen !== gen) return;
                this.queue.shift();
              } catch (retryError) {
                this.fail(retryError);
                return;
              }
              break;
            }
          } else {
            this.fail(e);
            break;
          }
        }
      }
      if (this.error) break;
    }

    if (this.gen === gen) {
      this.busy = false;
    }
  }

  append(buffer) {
    const sb = this.sb;
    return new Promise((resolve, reject) => {
      if (!sb) {
        reject(new Error('No SourceBuffer'));
        return;
      }

      const onUpdateEnd = () => {
        sb.removeEventListener('updateend', onUpdateEnd);
        sb.removeEventListener('error', onError);
        resolve();
      };

      const onError = () => {
        sb.removeEventListener('updateend', onUpdateEnd);
        sb.removeEventListener('error', onError);
        reject(new Error('video decode failed: ' + (this.video.error && this.video.error.message || this.mime)));
      };

      sb.addEventListener('updateend', onUpdateEnd);
      sb.addEventListener('error', onError);

      try {
        sb.appendBuffer(buffer);
      } catch (e) {
        sb.removeEventListener('updateend', onUpdateEnd);
        sb.removeEventListener('error', onError);
        reject(e);
      }
    });
  }

  fail(err) {
    this.error = err;
    this.queue.length = 0;
    if (this.onerror) this.onerror(err);
  }

  evictOld(keepSecs) {
    const sb = this.sb;
    return new Promise((resolve) => {
      try {
        const b = this.video.buffered;
        if (!b.length || !sb || sb.updating) {
          resolve();
          return;
        }
        const end = b.end(b.length - 1);
        const start = b.start(0);
        if (end - start <= keepSecs) {
          resolve();
          return;
        }

        const removeEnd = Math.min(end - keepSecs, this.video.currentTime - 1);
        const removeStart = b.start(0);

        if (removeEnd <= removeStart) {
          resolve();
          return;
        }

        const onEnd = () => {
          sb.removeEventListener('updateend', onEnd);
          sb.removeEventListener('error', onEnd);
          resolve();
        };

        sb.addEventListener('updateend', onEnd);
        sb.addEventListener('error', onEnd);

        sb.remove(removeStart, removeEnd);
      } catch (_) {
        resolve();
      }
    });
  }

  reset() {
    this.gen++;
    this.queue.length = 0;
    this.busy = false;
    this.mime = null;
    this.error = null;
    try { if (this.sb && this.ms && this.ms.readyState === 'open') this.ms.endOfStream(); } catch (_) {}
    try { if (this.objectUrl) URL.revokeObjectURL(this.objectUrl); } catch (_) {}
    this.objectUrl = null;
    try { this.video.removeAttribute('src'); this.video.load(); } catch (_) {}
    this.ms = null;
    this.sb = null;
  }

  async fetchSegment(path) {
    const r = await HC.api('/segments/' + path.split('/').map(encodeURIComponent).join('/'));
    return r.arrayBuffer();
  }
}

/* ------------------------------------------------------------------ live page */

const LIVE_POLL_MS = 4000;
const LIVE_KEEP_SEC = 90;
const LIVE_MAX_LAG_SEC = 30;
const LIVE_JOIN_SEC = 10;

class LiveTile {
  constructor(grid, cam, tier, h265) {
    this.cam = cam; this.tier = tier; this.h265 = h265;
    this.seen = new Set();
    this.player = null;

    const el = document.createElement('div');
    el.className = 'tile';
    el.innerHTML = `
      <div class="tile-media">
        <video muted playsinline></video>
        <div class="tile-badges"></div>
        <div class="tile-status"></div>
      </div>
      <div class="tile-bar">
        <span class="tile-name">${escapeHtml(cam)} / ${escapeHtml(tier)}</span>
        <button class="btn small mute" type="button" title="Unmute (audio is in the same segment)">🔇 unmute</button>
      </div>`;
    grid.appendChild(el);
    this.el = el;
    this.video = el.querySelector('video');
    this.statusEl = el.querySelector('.tile-status');

    if (h265) {
      const b = document.createElement('span');
      b.className = 'badge warn';
      b.textContent = 'H.265 — web playback may need H.264';
      b.title = 'This tier is flagged h265 in config; browsers generally play H.264 only.';
      el.querySelector('.tile-badges').appendChild(b);
    }

    el.querySelector('.mute').addEventListener('click', () => {
      this.video.muted = !this.video.muted;
      el.querySelector('.mute').textContent = this.video.muted ? '🔇 unmute' : '🔊 mute';
      this.video.play().catch(() => {});
    });
  }

  setStatus(s) {
    this.statusEl.textContent = s || '';
    this.statusEl.hidden = !s;
  }

  async start() {
    this.player = new SegmentPlayer(this.video);
    this.player.onerror = (e) => this.setStatus('player error: ' + e.message);
    this.loop();
  }

  async loop() {
    let failures = 0;
    for (;;) {
      if (this.player.error) {
        this.seen.clear();
        this.player.reset();
      }

      try {
        const segs = await HC.json(`/api/cameras/${encodeURIComponent(this.cam)}/${encodeURIComponent(this.tier)}/live/playlist`);
        for (const s of segs) {
          const key = `${s.start_ms}:${s.end_ms}`;
          if (this.seen.has(key)) continue;
          const buf = await this.player.fetchSegment(s.path);
          await this.player.push(buf);
          this.seen.add(key);
        }
        if (!this.player.busy) this.player.evictOld(LIVE_KEEP_SEC);
        this.goLive();

        if (this.player.error || segs.length === 0) {
          if (this.player.error) {
            this.setStatus('player error: ' + this.player.error.message);
          }
        } else if (this.video.buffered.length > 0 && !this.player.error) {
          this.setStatus('');
        }

        if (this.player.error) {
          failures++;
        } else if (segs.length === 0) {
          failures = 0;
        } else if (this.video.buffered.length > 0 && !this.player.error) {
          failures = 0;
        }
      } catch (e) {
        failures++;
        if (this.player.error) {
          this.setStatus('player error: ' + this.player.error.message);
        } else {
          this.setStatus(String(e.message || e));
        }
      }

      const delay = Math.min(LIVE_POLL_MS * Math.pow(2, failures), 60000);

      await HC.sleep(delay);
    }
  }

  goLive() {
    const b = this.video.buffered;
    if (!b.length) return;
    const end = b.end(b.length - 1);
    // Play clips through; only jump when joining or far behind.
    if (end - this.video.currentTime > LIVE_MAX_LAG_SEC || this.video.currentTime < b.start(0)) {
      this.video.currentTime = Math.max(b.start(0), end - LIVE_JOIN_SEC);
    }
    this.video.play().catch(() => { /* autoplay policy; user gesture (unmute) retries */ });
  }
}

// One entry per camera: prefer a browser-playable (non-H.265) tier, else the first.
function displayTier(cam) {
  const tiers = cam.tiers || [];
  return tiers.find((t) => !t.h265) || tiers[0] || null;
}

async function initLive() {
  const grid = document.getElementById('grid');
  const msg = document.getElementById('grid-msg');
  try {
    const cams = await HC.json('/api/cameras');
    if (!cams.length) { msg.textContent = 'No cameras configured.'; return; }
    let n = 0;
    for (const cam of cams) {
      const t = displayTier(cam);
      if (!t) continue;
      new LiveTile(grid, cam.name, t.tier, !!t.h265).start();
      n++;
    }
    if (!n) msg.textContent = 'No streams configured.';
  } catch (e) {
    msg.textContent = 'Failed to load cameras: ' + (e.message || e);
  }
}

/* ------------------------------------------------------------- history page */

const DAY_MS = 86400000;
const CONTIG_TOLERANCE_MS = 1500;

const hist = {
  cams: [],
  segments: [],
  dayFrom: 0,
  player: null,
  seekTo: null, // seconds to seek once appends drain
  run: 0,
};

async function initHistory() {
  const $ = (id) => document.getElementById(id);
  hist.player = new SegmentPlayer($('player'));

  try { hist.cams = await HC.json('/api/cameras'); } catch (e) {
    $('hist-msg').textContent = 'Failed to load cameras: ' + (e.message || e);
    return;
  }
  if (!hist.cams.length) { $('hist-msg').textContent = 'No cameras configured.'; return; }

  const selCam = $('sel-cam'), selTier = $('sel-tier'), dateIn = $('date');
  for (const c of hist.cams) {
    const o = document.createElement('option');
    o.value = c.name; o.textContent = c.name;
    selCam.appendChild(o);
  }
  function fillTiers() {
    const cam = hist.cams.find((c) => c.name === selCam.value);
    selTier.innerHTML = '';
    for (const t of (cam && cam.tiers) || []) {
      const o = document.createElement('option');
      o.value = t.tier;
      o.textContent = t.tier + (t.h265 ? ' (H.265)' : '');
      selTier.appendChild(o);
    }
  }
  selCam.addEventListener('change', () => { fillTiers(); loadDay(); });
  selTier.addEventListener('change', loadDay);
  dateIn.value = HC.todayStr();
  dateIn.addEventListener('change', loadDay);
  fillTiers();

  $('btn-load').addEventListener('click', loadDay);

  document.querySelectorAll('.btn.rate').forEach((b) => {
    b.addEventListener('click', () => {
      document.querySelectorAll('.btn.rate').forEach((x) => x.classList.remove('active'));
      b.classList.add('active');
      $('player').playbackRate = Number(b.dataset.rate);
    });
  });

  $('btn-download').addEventListener('click', () => {
    const q = `from=${hist.dayFrom}&to=${hist.dayFrom + DAY_MS - 1}` +
      ($('chk-remux').checked ? '&remux=1' : '');
    location.href = `/api/cameras/${encodeURIComponent(selCam.value)}/${encodeURIComponent(selTier.value)}/download?${q}`;
  });

  $('timeline').addEventListener('click', onTimelineClick);

  await loadDay();
}

async function loadDay() {
  const $ = (id) => document.getElementById(id);
  const cam = $('sel-cam').value, tier = $('sel-tier').value;
  if (!cam || !tier) return;
  const dateStr = $('date').value || HC.todayStr();
  hist.dayFrom = new Date(dateStr + 'T00:00:00').getTime();

  $('hist-msg').textContent = 'loading…';
  $('tl-label').textContent = '';
  try {
    hist.segments = await HC.json(
      `/api/cameras/${encodeURIComponent(cam)}/${encodeURIComponent(tier)}/segments` +
      `?from=${hist.dayFrom}&to=${hist.dayFrom + DAY_MS - 1}`);
  } catch (e) {
    hist.segments = [];
    $('hist-msg').textContent = 'Failed to load segments: ' + (e.message || e);
    return;
  }
  drawTimeline();
  $('hist-msg').textContent = hist.segments.length
    ? `${hist.segments.length} segment(s), ${HC.fmtBytes(hist.segments.reduce((a, s) => a + (s.bytes || 0), 0))} total — click the timeline to play.`
    : 'No recordings for this day.';
}

function drawTimeline() {
  const tl = document.getElementById('timeline');
  const hours = document.getElementById('tl-hours');
  tl.innerHTML = '';
  hours.innerHTML = '';
  const from = hist.dayFrom, span = DAY_MS;

  for (let h = 0; h < 24; h += 3) {
    const tick = document.createElement('span');
    tick.style.left = `${(h / 24) * 100}%`;
    tick.textContent = String(h).padStart(2, '0');
    hours.appendChild(tick);
  }

  for (const s of hist.segments) {
    const a = Math.max(s.start_ms, from);
    const b = Math.min(s.end_ms, from + span);
    if (b <= a) continue;
    const bar = document.createElement('div');
    bar.className = 'tl-bar';
    bar.style.left = `${((a - from) / span) * 100}%`;
    bar.style.width = `${Math.max(0.15, ((b - a) / span) * 100)}%`;
    bar.title = `${HC.fmtClock(s.start_ms)} – ${HC.fmtClock(s.end_ms)} (${HC.fmtBytes(s.bytes)})`;
    tl.appendChild(bar);
  }
}

function onTimelineClick(ev) {
  const tl = document.getElementById('timeline');
  const rect = tl.getBoundingClientRect();
  if (rect.width === 0) return;
  const ms = hist.dayFrom + ((ev.clientX - rect.left) / rect.width) * DAY_MS;

  let idx = hist.segments.findIndex((s) => ms >= s.start_ms && ms < s.end_ms);
  if (idx < 0) {
    // Nearest segment that started at or before the click.
    idx = -1;
    for (let i = 0; i < hist.segments.length; i++) {
      if (hist.segments[i].start_ms <= ms) idx = i;
    }
  }
  if (idx < 0) { setPlayMsg('No recording at that point.'); return; }
  playRun(idx, Math.max(ms, hist.segments[idx].start_ms));
}

/* Play the contiguous run of segments starting at `startIdx`, seeking to
 * `atMs`. Contiguity: next.start_ms <= prev.end_ms + tolerance. */
async function playRun(startIdx, atMs) {
  const $ = (id) => document.getElementById(id);
  const player = hist.player;
  const video = $('player');
  const segs = hist.segments;

  const myRun = ++hist.run;

  const run = [];
  for (let i = startIdx; i < segs.length; i++) {
    if (run.length && segs[i].start_ms > run[run.length - 1].end_ms + CONTIG_TOLERANCE_MS) break;
    run.push(segs[i]);
  }

  player.reset();

  // Offset (seconds from run start) of the click point.
  let offsetSec = 0;
  for (const s of run) {
    if (atMs >= s.start_ms && atMs < s.end_ms) { offsetSec += (atMs - s.start_ms) / 1000; break; }
    offsetSec += Math.max(0, s.end_ms - s.start_ms) / 1000;
  }
  hist.seekTo = offsetSec;

  setPlayMsg(`playing ${run.length} segment(s) from ${HC.fmtClock(atMs)}…`);
  for (const s of run) {
    try {
      const buf = await player.fetchSegment(s.path);
      if (myRun !== hist.run) return;
      await player.push(buf);
      if (myRun !== hist.run) return;
    } catch (e) {
      if (myRun !== hist.run) return;
      setPlayMsg('segment fetch failed: ' + (e.message || e));
      return;
    }
    if (player.error) {
      setPlayMsg('player error: ' + player.error.message);
      return;
    }
  }

  // Seek once the queue drains and data is buffered.
  const deadline = Date.now() + 20000;
  const t = setInterval(() => {
    if (myRun !== hist.run) {
      clearInterval(t);
      return;
    }
    if (player.error) {
      clearInterval(t);
      setPlayMsg('player error: ' + player.error.message);
      return;
    }
    if (!player.queue.length && !player.busy && video.buffered.length) {
      clearInterval(t);
      try { video.currentTime = Math.min(hist.seekTo, video.buffered.end(video.buffered.length - 1)); } catch (_) {}
      video.play().catch(() => {});
      setPlayMsg('');
    } else if (Date.now() > deadline) {
      clearInterval(t);
      setPlayMsg('playback did not start (codec unsupported?).');
    }
  }, 100);

  video.onended = () => { /* run finished naturally */ };
}

function setPlayMsg(s) { document.getElementById('play-msg').textContent = s || ''; }

/* -------------------------------------------------------------- status page */

async function initStatus() {
  const refresh = async () => {
    let s;
    try { s = await HC.json('/api/status'); } catch (e) {
      document.getElementById('status-meta').textContent = 'failed: ' + (e.message || e);
      return;
    }
    document.getElementById('status-meta').textContent =
      `updated ${HC.fmtClock(s.now_ms)} (server time ${s.generated_at || '—'}) · auto-refresh 10s`;

    document.getElementById('db-stats').textContent =
      `${s.db.segments} segments indexed · ${HC.fmtBytes(s.db.total_bytes)} recorded`;

    const fill = document.getElementById('diskbar-fill');
    const label = document.getElementById('disk-label');
    const wmLow = document.getElementById('wm-low');
    const wmHigh = document.getElementById('wm-high');
    if (s.disk) {
      const frac = s.disk.used_fraction || 0;
      fill.style.width = `${Math.min(100, frac * 100)}%`;
      fill.className = 'diskbar-fill ' + (frac >= s.high_watermark ? 'red' : frac >= s.low_watermark ? 'amber' : 'green');
      wmLow.style.left = `${s.low_watermark * 100}%`;
      wmHigh.style.left = `${s.high_watermark * 100}%`;
      label.textContent =
        `${HC.fmtBytes(s.disk.used_bytes)} used of ${HC.fmtBytes(s.disk.total_bytes)} ` +
        `(${(frac * 100).toFixed(1)}%) · ${HC.fmtBytes(s.disk.avail_bytes)} free · ` +
        `retention deletes oldest-first above ${(s.high_watermark * 100).toFixed(0)}%, down to ${(s.low_watermark * 100).toFixed(0)}%`;
    } else {
      fill.style.width = '0%';
      label.textContent = 'disk usage unavailable (recordings root not readable?)';
    }

    const rows = document.getElementById('cam-rows');
    rows.innerHTML = '';
    for (const cam of s.cameras || []) {
      const tiers = cam.tiers || [];
      const tr = document.createElement('tr');
      if (!tiers.length) {
        tr.innerHTML =
          `<td>${escapeHtml(cam.name)}</td><td class="muted">&mdash;</td>` +
          `<td class="muted">never</td>` +
          `<td><span class="dot red"></span> never</td>`;
        rows.appendChild(tr);
        continue;
      }
      // One row per camera: every tier's last segment in one cell; the dot
      // tracks the freshest tier so a camera stays green while any stream records.
      let best = null;
      for (const t of tiers) {
        if (t.age_ms != null && (best == null || t.age_ms < best.age_ms)) best = t;
      }
      const age = best ? best.age_ms : null;
      const cls = age == null ? 'red' : age < 60000 ? 'green' : age < 300000 ? 'amber' : 'red';
      const lastDetail = tiers
        .map((t) => `${escapeHtml(t.tier)}: ${t.age_ms == null ? 'never' : HC.fmtDateTime(t.last_segment_ms)}`)
        .join(' &middot; ');
      tr.innerHTML =
        `<td>${escapeHtml(cam.name)}</td><td>${tiers.map((t) => escapeHtml(t.tier)).join(' + ')}</td>` +
        `<td>${lastDetail}</td>` +
        `<td><span class="dot ${cls}"></span> ${HC.fmtAge(age)}</td>`;
      rows.appendChild(tr);
    }
    if (!(s.cameras || []).length) {
      rows.innerHTML = '<tr><td colspan="4" class="muted">no cameras configured</td></tr>';
    }
  };
  refresh();
  setInterval(refresh, 10000);
}

/* --------------------------------------------------------------- login page */

async function initLogin() {
  const form = document.getElementById('login-form');
  const err = document.getElementById('login-error');
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    err.hidden = true;
    const password = document.getElementById('password').value;
    try {
      // POST /login sets the session cookie and 303-redirects to /; fetch
      // follows the redirect, so a 2xx response means success.
      await HC.api('/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password }),
      });
      location.href = '/';
    } catch (e) {
      err.textContent = String(e.message || e);
      err.hidden = false;
    }
  });
}

/* ------------------------------------------------------------------- shared */

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

const logoutBtn = document.getElementById('logout');
if (logoutBtn) {
  logoutBtn.addEventListener('click', async () => {
    try { await HC.api('/logout', { method: 'POST' }); } catch (_) { /* already gone */ }
    location.href = '/login';
  });
}

const page = document.body.dataset.page;
try {
  if (page === 'live') initLive();
  else if (page === 'history') initHistory();
  else if (page === 'status') initStatus();
  else if (page === 'login') initLogin();
} catch (e) {
  console.error(e);
}
