/* History page timeline editor */
'use strict';

(function() {
  if (document.body.dataset.page !== 'timeline') return;


  // State
  let cams = [];
  let cam = null;
  let tier = null;
  let dayFrom = 0;
  let segments = [];
  let view = { from: 0, to: 0 };
  let playing = false;
  let runToken = 0;
  let timeMap = [];
  let rate = 1;
  let loadSeq = 0;
  let pendingTarget = null;
  let seeking = false;

  // Canvas colors
  const colors = {
    accent: null,
    border: null,
    muted: null,
    text: null,
  };

  // Draw cache to avoid unnecessary redraws
  const lastDrawState = {
    playMs: null,
    viewFrom: null,
    viewTo: null,
    hoverX: null,
    segmentsLen: null,
    canvasWidth: null,
    canvasHeight: null,
  };

  // Playback
  const player = new SegmentPlayer(document.getElementById('player'));
  const video = document.getElementById('player');

  // Playback timers
  let updateURLTimer = null;
  let refreshTimer = null;

  // Thumbnail cache
  const thumbCache = new Map();
  const thumbInFlight = new Map();
  const THUMB_CACHE_MAX = 600;
  let hoverWanted = null;
  let previewLoading = false;

  // Drag state
  let dragging = false;
  let dragWasPlaying = false;
  let scrubMs = null;
  let scrubHideTimer = null;
  let hoverX = null;
  const activePointers = new Map();

  function positionMemo() {
    return {
      offset: currentWallTime() == null ? null : currentWallTime() - dayFrom,
      play: playing,
    };
  }

  function openAt(memo) {
    if (segments.length === 0) {
      return;
    }
    if (memo.offset != null) {
      seekTo(dayFrom + memo.offset, { play: memo.play });
    } else {
      seekTo(segments[segments.length - 1].end_ms - 2000, { play: false });
    }
  }

  // DOM refs
  const $ = (id) => document.getElementById(id);
  const camsEl = $('cams');
  const selTier = $('sel-tier');
  const dateIn = $('date');
  const btnDownload = $('btn-download');
  const chkRemux = $('chk-remux');
  const stageMsg = $('stage-msg');
  const scrubImg = $('scrub-img');
  const clockEl = $('clock');
  const stageTime = $('stage-time');
  const timeline = $('timeline');
  const tlCanvas = $('tl-canvas');
  const overview = $('overview');
  const ovCanvas = $('ov-canvas');
  const ovWindow = $('ov-window');
  const filmstrip = $('filmstrip');
  const hover = $('hover');
  const hoverImg = $('hover-img');
  const hoverTime = $('hover-time');
  const viewLabel = $('view-label');
  const speeds = $('speeds');
  const btnMute = $('btn-mute');
  const btnFull = $('btn-full');

  // Canvas contexts
  const tlCtx = tlCanvas.getContext('2d');
  const ovCtx = ovCanvas.getContext('2d');

  function readCanvasColors() {
    const style = getComputedStyle(document.documentElement);
    colors.accent = style.getPropertyValue('--accent').trim();
    colors.border = style.getPropertyValue('--border').trim();
    colors.muted = style.getPropertyValue('--muted').trim();
    colors.text = style.getPropertyValue('--text').trim();
  }

  function init() {
    (async () => {
    try {
      readCanvasColors();
      cams = await HC.json('/api/cameras');
      if (!cams.length) {
        stageMsg.textContent = 'No cameras configured.';
        return;
      }
      buildSpeedButtons();
      wireControls();
      
      // Read URL state
      const params = new URLSearchParams(location.search);
      cam = params.get('cam');
      tier = params.get('tier');
      const date = params.get('date');
      const t = params.get('t');

      if (!cam || !cams.find(c => c.name === cam)) {
        cam = cams[0].name;
      }
      
      const camObj = cams.find(c => c.name === cam);
      if (!tier || !camObj.tiers.find(t2 => t2.tier === tier)) {
        tier = camObj.tiers[0]?.tier || null;
      }
      buildCamButtons();
      buildTierSelect();

      dayFrom = date ? new Date(date + 'T00:00:00').getTime() : new Date().setHours(0,0,0,0);
      dateIn.value = localDate(dayFrom);

      await loadSegments();
      
      if (t) {
        seekTo(Number(t), { play: false });
      } else {
        // Open last recording of the day paused
        const ranges = HistoryCore.ranges(segments);
        if (ranges.length) {
          const last = ranges[ranges.length - 1];
          seekTo(last.end - 2000, { play: false });
        }
      }
    } catch (e) {
      stageMsg.textContent = 'Failed to load cameras: ' + (e.message || e);
    }
    })();
  }

  function buildCamButtons() {
    camsEl.innerHTML = '';
    for (const c of cams) {
      const btn = document.createElement('button');
      btn.className = 'chip' + (c.name === cam ? ' active' : '');
      btn.textContent = c.name;
      btn.dataset.cam = c.name;
      btn.addEventListener('click', () => {
        const memo = positionMemo();
        cam = c.name;
        buildCamButtons();
        const camObj = cams.find(x => x.name === cam);
        if (camObj.tiers.length && !camObj.tiers.find(t2 => t2.tier === tier)) {
          tier = camObj.tiers[0].tier;
        }
        buildTierSelect();
        loadSegments(() => openAt(memo));
      });
      camsEl.appendChild(btn);
    }
  }

  function buildTierSelect() {
    selTier.innerHTML = '';
    const camObj = cams.find(c => c.name === cam);
    for (const t of camObj?.tiers || []) {
      const opt = document.createElement('option');
      opt.value = t.tier;
      opt.textContent = t.tier + (t.h265 ? ' (H.265)' : '');
      if (t.tier === tier) opt.selected = true;
      selTier.appendChild(opt);
    }
  }

  function buildSpeedButtons() {
    speeds.querySelectorAll('button').forEach(btn => {
      btn.addEventListener('click', () => {
        speeds.querySelectorAll('button').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        rate = Number(btn.dataset.rate);
        video.playbackRate = rate;
      });
    });
  }

  function wireControls() {
    selTier.addEventListener('change', () => {
      const memo = positionMemo();
      tier = selTier.value;
      loadSegments(() => openAt(memo));
    });

    dateIn.addEventListener('change', () => {
      const memo = positionMemo();
      dayFrom = new Date(dateIn.value + 'T00:00:00').getTime();
      view = { from: dayFrom, to: dayFrom + HistoryCore.DAY_MS };
      loadSegments(() => openAt(memo));
    });

    $('day-prev').addEventListener('click', () => {
      const memo = positionMemo();
      const d = new Date(dayFrom);
      d.setDate(d.getDate() - 1);
      dayFrom = new Date(d).setHours(0,0,0,0);
      dateIn.value = localDate(dayFrom);
      view = { from: dayFrom, to: dayFrom + HistoryCore.DAY_MS };
      loadSegments(() => openAt(memo));
    });

    $('day-next').addEventListener('click', () => {
      const memo = positionMemo();
      const d = new Date(dayFrom);
      d.setDate(d.getDate() + 1);
      dayFrom = new Date(d).setHours(0,0,0,0);
      dateIn.value = localDate(dayFrom);
      view = { from: dayFrom, to: dayFrom + HistoryCore.DAY_MS };
      loadSegments(() => openAt(memo));
    });

    updateDayNextButton();

    $('day-today').addEventListener('click', () => {
      const memo = positionMemo();
      dayFrom = new Date().setHours(0,0,0,0);
      dateIn.value = localDate(dayFrom);
      view = { from: dayFrom, to: dayFrom + HistoryCore.DAY_MS };
      loadSegments(() => openAt(memo));
    });

    updateDayNextButton();

    btnDownload.addEventListener('click', () => {
      const q = `from=${dayFrom}&to=${dayFrom + HistoryCore.DAY_MS - 1}` +
        (chkRemux.checked ? '&remux=1' : '');
      location.href = `/api/cameras/${encodeURIComponent(cam)}/${encodeURIComponent(tier)}/download?${q}`;
    });

    $('btn-play').addEventListener('click', togglePlay);
    $('btn-back').addEventListener('click', () => nudge(-10000));
    $('btn-fwd').addEventListener('click', () => nudge(10000));
    $('btn-prev-rec').addEventListener('click', prevRecording);
    $('btn-next-rec').addEventListener('click', nextRecording);

    video.addEventListener('play', () => {
      playing = true;
      updatePlayButton();
      startPlaybackTimers();
    });

    video.addEventListener('pause', () => {
      if (!seeking) {
        playing = false;
        updatePlayButton();
        stopPlaybackTimers();
      }
    });

    btnMute.addEventListener('click', () => {
      video.muted = !video.muted;
      btnMute.textContent = video.muted ? '🔇' : '🔊';
      btnMute.setAttribute('aria-label', video.muted ? 'Unmute' : 'Mute');
    });

    btnFull.addEventListener('click', toggleFullscreen);

    $('zoom-in').addEventListener('click', () => zoomView(0.5));
    $('zoom-out').addEventListener('click', () => zoomView(2));

    document.querySelectorAll('.editor-controls [data-span]').forEach(btn => {
      btn.addEventListener('click', () => {
        const span = Number(btn.dataset.span);
        const center = currentWallTime() ?? (view.from + view.to) / 2;
        view = HistoryCore.pan({ from: center - span / 2, to: center + span / 2 }, 0, dayFrom);
        drawAll();
        scheduleFilmstrip();
      });
    });

    // Timeline interactions
    timeline.addEventListener('pointerdown', onTimelinePointerDown);
    timeline.addEventListener('pointermove', onTimelinePointerMove);
    timeline.addEventListener('pointerup', onTimelinePointerUp);
    timeline.addEventListener('pointercancel', onTimelinePointerUp);
    timeline.addEventListener('pointerleave', onTimelinePointerLeave);
    timeline.addEventListener('wheel', onTimelineWheel, { passive: false });

    overview.addEventListener('pointerdown', onOverviewPointerDown);
    overview.addEventListener('pointermove', onOverviewPointerMove);
    overview.addEventListener('pointerup', onOverviewPointerUp);
    overview.addEventListener('pointercancel', onOverviewPointerUp);

    window.addEventListener('resize', () => {
      drawAll();
      scheduleFilmstrip();
    });

    // Keyboard shortcuts
    document.addEventListener('keydown', onKeyDown);

    // Hide the scrub image once the seek settles
    video.addEventListener('seeked', onScrubSettle);
    video.addEventListener('loadeddata', onScrubSettle);
  }

  async function loadSegments(onDone, opts = {}) {
    const mySeq = ++loadSeq;
    if (!opts.quiet) {
      stageMsg.textContent = 'Loading…';
    }
    try {
      const segs = await HC.json(
        `/api/cameras/${encodeURIComponent(cam)}/${encodeURIComponent(tier)}/segments` +
        `?from=${dayFrom}&to=${dayFrom + HistoryCore.DAY_MS - 1}`
      );
      if (mySeq !== loadSeq) return;
      segments = segs;
    } catch (e) {
      if (mySeq !== loadSeq) return;
      if (!opts.quiet) {
        segments = [];
        stageMsg.textContent = 'Failed to load segments: ' + (e.message || e);
      }
      return;
    }

    if (segments.length === 0) {
      runToken++;
      playing = false;
      updatePlayButton();
      if (view.from < dayFrom || view.to > dayFrom + HistoryCore.DAY_MS || view.to <= view.from) {
        view = { from: dayFrom, to: dayFrom + HistoryCore.DAY_MS };
      }
      player.reset();
      timeMap = [];
      pendingTarget = null;
      seeking = false;
      stageMsg.textContent = 'No recordings on this day';
      updateDayNextButton();
      updateURL();
      drawAll();
      scheduleFilmstrip();
      return;
    }

    if (!opts.quiet && (view.from < dayFrom || view.to > dayFrom + HistoryCore.DAY_MS || view.to <= view.from)) {
      view = { from: dayFrom, to: dayFrom + HistoryCore.DAY_MS };
    }

    drawAll();
    if (!opts.quiet) {
      scheduleFilmstrip();
    }
    if (!opts.quiet) {
      stageMsg.textContent = '';
    }
    updateDayNextButton();
    updateURL();

    if (onDone) {
      onDone();
    }
  }

  function currentWallTime() {
    if (pendingTarget != null) return pendingTarget;
    return HistoryCore.wallFromMedia(timeMap, video.currentTime);
  }

  function startPlaybackTimers() {
    if (updateURLTimer) return;
    
    updateURLTimer = setInterval(() => {
      updateURL();
    }, 3000);

    refreshTimer = setInterval(() => {
      const mySeq = ++loadSeq;
      if (localDate(dayFrom) === localDate(Date.now())) {
        HC.json(
          `/api/cameras/${encodeURIComponent(cam)}/${encodeURIComponent(tier)}/segments` +
          `?from=${dayFrom}&to=${dayFrom + HistoryCore.DAY_MS - 1}`
        ).then(segs => {
          if (mySeq !== loadSeq) return;
          segments = segs;
          drawAll();
          scheduleFilmstrip();
        }).catch(() => {});
      }
    }, 20000);
  }

  function stopPlaybackTimers() {
    if (updateURLTimer) {
      clearInterval(updateURLTimer);
      updateURLTimer = null;
    }
    if (refreshTimer) {
      clearInterval(refreshTimer);
      refreshTimer = null;
    }
  }

  function updateDayNextButton() {
    const btn = $('day-next');
    if (!btn) return;
    const today = new Date();
    today.setHours(0, 0, 0, 0);
    btn.disabled = dayFrom >= today.getTime();
  }

  async function seekTo(ms, opts = {}) {
    const myToken = ++runToken;
    seeking = true;
    timeMap = [];
    player.reset();
    pendingTarget = ms;
    stageMsg.textContent = 'Loading…';

    let i = HistoryCore.indexAt(segments, ms);
    if (i < 0) {
      const last = segments[segments.length - 1];
      if (!last) {
        pendingTarget = null;
        seeking = false;
        stageMsg.textContent = 'No recordings on this day';
        return;
      }
      // Past the newest footage: show its final moments.
      i = segments.length - 1;
      ms = Math.max(last.start_ms, last.end_ms - 2000);
      pendingTarget = ms;
    }
    let first = true;

    while (myToken === runToken) {
      const seg = segments[i];
      if (!seg) {
        await HC.sleep(1000);
        if (myToken !== runToken) return;
        continue;
      }

      // Check if we have enough buffered
      const buffered = video.buffered;
      if (buffered.length) {
        const bufferedEnd = buffered.end(buffered.length - 1);
        if (bufferedEnd - video.currentTime > 30) {
          await HC.sleep(500);
          if (myToken !== runToken) return;
          continue;
        }
      }

      const before = buffered.length ? buffered.end(buffered.length - 1) : 0;

      // Fetch and push
      try {
        const buf = await player.fetchSegment(seg.path);
        if (myToken !== runToken) return;
        
        await player.push(buf);
        if (myToken !== runToken) return;

        // Wait for append to complete
        while (myToken === runToken && (player.busy || player.queue.length)) {
          await HC.sleep(10);
        }
        if (myToken !== runToken) return;

        // Read buffered fresh
        const bufferedNow = video.buffered;
        const after = bufferedNow.length ? bufferedNow.end(bufferedNow.length - 1) : 0;

        // Push to timeMap
        timeMap.push({
          startMs: seg.start_ms,
          endMs: seg.end_ms,
          mediaStart: before,
          mediaEnd: after
        });

        // Seek on first append
        if (first) {
          const targetMedia = (ms - seg.start_ms) / 1000;
          const desired = before + Math.max(0, targetMedia);
          video.currentTime = Math.min(desired, after - 0.05);
          video.playbackRate = rate;
          
          stageMsg.textContent = '';
          pendingTarget = null;
          seeking = false;
          updateURL();
          
          if (opts.play) {
            video.play().catch(() => {});
          } else {
            video.pause();
          }
          
          first = false;
        }

        i++;

        // Evict old data
        if (!player.busy) {
          await player.evictOld(90);
          if (myToken !== runToken) return;
          
          const cutoff = video.currentTime - 100;
          timeMap = timeMap.filter(e => e.mediaEnd > cutoff);
        }

      } catch (e) {
        if (myToken !== runToken) return;
        seeking = false;
        pendingTarget = null;
        stageMsg.textContent = 'Segment fetch failed: ' + (e.message || e);
        return;
      }

      if (player.error) {
        if (myToken !== runToken) return;
        seeking = false;
        pendingTarget = null;
        stageMsg.textContent = 'Player error: ' + player.error.message;
        return;
      }
    }
  }

  function togglePlay() {
    if (segments.length === 0) return;
    
    if (timeMap.length === 0 && pendingTarget == null) {
      seekTo(segments[0].start_ms, { play: true });
    } else {
      if (video.paused) {
        video.play().catch(() => {});
      } else {
        video.pause();
      }
    }
  }

  function updatePlayButton() {
    const btn = $('btn-play');
    btn.textContent = playing ? '⏸' : '▶';
    btn.setAttribute('aria-label', playing ? 'Pause' : 'Play');
  }

  function localDate(ms) {
    const d = new Date(ms);
    const p = (x) => String(x).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
  }

  function nudge(ms) {
    const t = currentWallTime();
    if (t == null) return;
    seekTo(t + ms, { play: playing });
  }

  function prevRecording() {
    const ranges = HistoryCore.ranges(segments);
    const t = currentWallTime();
    if (t == null) return;
    const prev = HistoryCore.prevRange(ranges, t);
    if (prev != null) {
      seekTo(prev, { play: playing });
    }
  }

  function nextRecording() {
    const ranges = HistoryCore.ranges(segments);
    const t = currentWallTime();
    if (t == null) return;
    const next = HistoryCore.nextRange(ranges, t);
    if (next != null) {
      seekTo(next, { play: playing });
    }
  }

  function zoomView(factor) {
    const center = (view.from + view.to) / 2;
    view = HistoryCore.zoom(view, center, factor, dayFrom);
    drawAll();
    scheduleFilmstrip();
    updateURL();
  }

  function panView(deltaMs) {
    view = HistoryCore.pan(view, deltaMs, dayFrom);
    drawAll();
    scheduleFilmstrip();
    updateURL();
  }

  function onTimelinePointerDown(ev) {
    if (ev.button !== 0) return;
    ev.preventDefault();
    timeline.setPointerCapture(ev.pointerId);
    activePointers.set(ev.pointerId, true);

    if (activePointers.size >= 2) {
      if (dragging) endScrub();
      dragging = false;
      return;
    }

    const rect = timeline.getBoundingClientRect();
    const x = ev.clientX - rect.left;
    const ms = HistoryCore.xToMs(view, rect.width, x);

    dragging = true;
    scrubMs = ms;
    dragWasPlaying = playing;
    if (playing) {
      playing = false;
      video.pause();
    }

    hover.hidden = false;
    showHover(ev.clientX, ev.clientY, ms);
    requestPreview(ms);
    drawAll();
  }

  function onTimelinePointerMove(ev) {
    if (activePointers.has(ev.pointerId)) {
      // Pinch zoom when two pointers are down
      if (activePointers.size === 2) {
        const ids = [...activePointers.keys()];
        const p1 = timeline.getBoundingClientRect();
        const prevDist = Math.abs(ev.clientX - ids[0]);
        const newDist = Math.abs(ev.clientX - ids[1]);
        if (prevDist > 0) {
          const factor = prevDist / newDist;
          const center = (view.from + view.to) / 2;
          view = HistoryCore.zoom(view, center, factor, dayFrom);
          drawAll();
          scheduleFilmstrip();
        }
        return;
      }
    }

    const rect = timeline.getBoundingClientRect();
    const x = ev.clientX - rect.left;
    const ms = HistoryCore.xToMs(view, rect.width, x);

    hoverX = x;
    hover.hidden = false;
    showHover(ev.clientX, ev.clientY, ms);
    requestPreview(ms);

    if (dragging) {
      scrubMs = ms;
      drawTimeline();
    }
  }

  function onTimelinePointerUp(ev) {
    activePointers.delete(ev.pointerId);
    if (!dragging || activePointers.size >= 1) return;

    dragging = false;
    const target = scrubMs ?? HistoryCore.xToMs(view, timeline.getBoundingClientRect().width, ev.clientX - timeline.getBoundingClientRect().left);
    seekTo(target, { play: dragWasPlaying });

    if (scrubHideTimer) clearTimeout(scrubHideTimer);
    scrubHideTimer = setTimeout(() => {
      scrubImg.hidden = true;
    }, 3000);

    if (dragWasPlaying) {
      playing = true;
      updatePlayButton();
    }
  }

  function onTimelinePointerLeave() {
    if (!dragging) {
      hover.hidden = true;
      hoverX = null;
      drawTimeline();
    }
  }

  function onTimelineWheel(ev) {
    ev.preventDefault();
    const rect = timeline.getBoundingClientRect();
    const x = ev.clientX - rect.left;
    const ms = HistoryCore.xToMs(view, rect.width, x);

    let delta = ev.deltaY;
    if (ev.deltaMode === 1) delta *= 16;

    if (ev.shiftKey || Math.abs(ev.deltaX) > Math.abs(ev.deltaY)) {
      const deltaMs = ((ev.deltaX || delta) / rect.width) * (view.to - view.from);
      panView(deltaMs);
    } else {
      const factor = Math.exp(delta * 0.0015);
      view = HistoryCore.zoom(view, ms, factor, dayFrom);
      drawAll();
      scheduleFilmstrip();
      updateURL();
    }
  }

  function onOverviewPointerDown(ev) {
    if (ev.button !== 0) return;
    ev.preventDefault();
    overview.setPointerCapture(ev.pointerId);
    onOverviewDrag(ev);
  }

  function onOverviewPointerMove(ev) {
    if (ev.buttons === 1) {
      onOverviewDrag(ev);
    }
  }

  function onOverviewPointerUp(ev) {
    // Overview uses pointer capture; releasing just stops the drag
  }

  function onOverviewDrag(ev) {
    const rect = overview.getBoundingClientRect();
    const x = ev.clientX - rect.left;
    const ms = dayFrom + (x / rect.width) * HistoryCore.DAY_MS;
    const span = view.to - view.from;
    view = HistoryCore.pan({ from: ms - span / 2, to: ms + span / 2 }, 0, dayFrom);
    drawAll();
    scheduleFilmstrip();
    updateURL();
  }

  function onScrubSettle() {
    if (dragging) return;
    if (scrubHideTimer) {
      clearTimeout(scrubHideTimer);
      scrubHideTimer = null;
    }
    scrubImg.hidden = true;
  }

  function endScrub() {
    dragging = false;
    if (scrubHideTimer) clearTimeout(scrubHideTimer);
    scrubHideTimer = setTimeout(() => {
      scrubImg.hidden = true;
    }, 3000);
  }

  function onKeyDown(ev) {
    if (ev.target.tagName === 'INPUT' || ev.target.tagName === 'SELECT' || ev.target.tagName === 'TEXTAREA') {
      return;
    }

    switch (ev.key) {
      case ' ':
      case 'k':
        ev.preventDefault();
        togglePlay();
        break;
      case 'j':
        ev.preventDefault();
        nudge(-10000);
        break;
      case 'l':
        ev.preventDefault();
        nudge(10000);
        break;
      case 'ArrowLeft':
        ev.preventDefault();
        nudge(ev.shiftKey ? -60000 : -2000);
        break;
      case 'ArrowRight':
        ev.preventDefault();
        nudge(ev.shiftKey ? 60000 : 2000);
        break;
      case ',':
        ev.preventDefault();
        video.pause();
        video.currentTime -= 1/15;
        break;
      case '.':
        ev.preventDefault();
        video.pause();
        video.currentTime += 1/15;
        break;
      case '[':
        ev.preventDefault();
        prevRecording();
        break;
      case ']':
        ev.preventDefault();
        nextRecording();
        break;
      case '+':
      case '=':
        ev.preventDefault();
        zoomView(0.5);
        break;
      case '-':
      case '_':
        ev.preventDefault();
        zoomView(2);
        break;
      case '1':
      case '2':
      case '3':
      case '4': {
        ev.preventDefault();
        const spans = [HistoryCore.DAY_MS, 21600000, 3600000, 600000];
        const span = spans[Number(ev.key) - 1];
        const center = currentWallTime() ?? (view.from + view.to) / 2;
        view = HistoryCore.pan({ from: center - span / 2, to: center + span / 2 }, 0, dayFrom);
        drawAll();
        scheduleFilmstrip();
        updateURL();
        break;
      }
      case 'f':
        ev.preventDefault();
        toggleFullscreen();
        break;
      case 'm':
        ev.preventDefault();
        btnMute.click();
        break;
    }
  }

  function toggleFullscreen() {
    const stage = $('stage');
    if (!document.fullscreenElement) {
      stage.requestFullscreen().catch(() => {});
    } else {
      document.exitFullscreen().catch(() => {});
    }
  }

  function getThumb(ms) {
    const camObj = cams.find(c => c.name === cam);
    const thumbTier = camObj?.tiers.find(t => t.tier === 'sub') ? 'sub' : tier;
    const rounded = Math.floor(ms / 2000) * 2000;
    const key = `${cam}:${thumbTier}:${rounded}`;

    // Return cached
    if (thumbCache.has(key)) {
      return Promise.resolve(thumbCache.get(key));
    }

    // Return in-flight promise
    if (thumbInFlight.has(key)) {
      return thumbInFlight.get(key);
    }

    // Fetch new
    const promise = HC.api(`/api/cameras/${encodeURIComponent(cam)}/${encodeURIComponent(thumbTier)}/thumb?t=${rounded}`)
      .then(r => r.blob())
      .then(blob => {
        const objUrl = URL.createObjectURL(blob);
        thumbCache.set(key, objUrl);

        // Evict old entries (FIFO)
        if (thumbCache.size > THUMB_CACHE_MAX) {
          const firstKey = thumbCache.keys().next().value;
          const oldUrl = thumbCache.get(firstKey);
          URL.revokeObjectURL(oldUrl);
          thumbCache.delete(firstKey);
        }

        return objUrl;
      })
      .catch(() => null);

    thumbInFlight.set(key, promise);
    promise.finally(() => {
      thumbInFlight.delete(key);
    });

    return promise;
  }

  function showHover(x, y, ms) {
    hover.hidden = false;

    const rect = timeline.getBoundingClientRect();
    const hoverRect = hover.getBoundingClientRect();
    const winW = window.innerWidth;

    // Position above timeline, centered on pointer x, clamped to window
    let left = x - hoverRect.width / 2;
    let top = rect.top - hoverRect.height - 8;

    if (left < 8) left = 8;
    if (left + hoverRect.width > winW - 8) left = winW - hoverRect.width - 8;
    if (top < 8) top = rect.bottom + 8;

    hover.style.left = left + 'px';
    hover.style.top = top + 'px';

    hoverTime.textContent = HC.fmtDateTime(ms);
  }

  function requestPreview(ms) {
    const idx = HistoryCore.indexAt(segments, ms);
    if (idx === -1 || !segments[idx] || ms < segments[idx].start_ms || ms >= segments[idx].end_ms) {
      hoverImg.removeAttribute('src');
      hoverTime.textContent = HC.fmtDateTime(ms) + ' · No recording';
      return;
    }

    hoverWanted = { ms, cam };

    if (previewLoading) {
      return;
    }

    previewLoading = true;
    getThumb(ms).then(objUrl => {
      previewLoading = false;

      if (hoverWanted && hoverWanted.ms === ms && hoverWanted.cam === cam) {
        if (objUrl) {
          if (!hover.hidden) {
            hoverImg.src = objUrl;
          }
          if (dragging) {
            scrubImg.src = objUrl;
            scrubImg.hidden = false;
          }
        } else {
          hoverImg.removeAttribute('src');
          hoverTime.textContent = HC.fmtDateTime(ms) + ' · No recording';
        }
      }

      // Load newest wanted if changed
      if (hoverWanted && (hoverWanted.ms !== ms || hoverWanted.cam !== cam)) {
        requestPreview(hoverWanted.ms);
      }
    });
  }

  function drawAll() {
    drawTimeline();
    drawOverview();
  }

  function drawTimeline() {
    const rect = timeline.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    const w = rect.width;
    const h = rect.height;

    // Only resize canvas if dimensions changed
    const targetW = Math.round(w * dpr);
    const targetH = Math.round(h * dpr);
    if (tlCanvas.width !== targetW || tlCanvas.height !== targetH) {
      tlCanvas.width = targetW;
      tlCanvas.height = targetH;
      tlCtx.scale(dpr, dpr);
      lastDrawState.canvasWidth = w;
      lastDrawState.canvasHeight = h;
    }

    // Clear
    tlCtx.clearRect(0, 0, w, h);

    // Draw recorded ranges
    const ranges = HistoryCore.ranges(segments);
    tlCtx.save();
    tlCtx.globalAlpha = 0.45;
    tlCtx.fillStyle = colors.accent;
    for (const range of ranges) {
      const x1 = HistoryCore.msToX(view, w, range.start);
      const x2 = HistoryCore.msToX(view, w, range.end);
      if (x2 >= 0 && x1 < w) {
        tlCtx.fillRect(x1, 8, x2 - x1, h - 22);
      }
    }
    tlCtx.restore();
    tlCtx.globalAlpha = 1;

    // Draw ticks and labels
    const tickStep = HistoryCore.tickStep(view.to - view.from, w);
    tlCtx.strokeStyle = colors.border;
    tlCtx.lineWidth = 1;
    tlCtx.fillStyle = colors.muted;
    tlCtx.font = '11px system-ui';
    tlCtx.textAlign = 'center';

    // Align ticks to local day start, not epoch
    const dayOffset = dayFrom - new Date(dayFrom).setHours(0, 0, 0, 0);
    const firstTickAligned = Math.ceil((view.from - dayOffset) / tickStep) * tickStep + dayOffset;
    
    for (let t = firstTickAligned; t <= view.to; t += tickStep) {
      if (t < view.from || t > view.to) continue;
      const x = HistoryCore.msToX(view, w, t);
      if (x < 0 || x > w) continue;

      tlCtx.beginPath();
      tlCtx.moveTo(x, 0);
      tlCtx.lineTo(x, h - 18);
      tlCtx.stroke();

      tlCtx.textAlign = x < 24 ? 'left' : x > w - 24 ? 'right' : 'center';

      const date = new Date(t);
      const showSeconds = tickStep < 60000;
      const hh = String(date.getHours()).padStart(2, '0');
      const mm = String(date.getMinutes()).padStart(2, '0');
      const ss = String(date.getSeconds()).padStart(2, '0');
      const label = showSeconds ? `${hh}:${mm}:${ss}` : `${hh}:${mm}`;
      tlCtx.fillText(label, x, h - 5);
    }

    // Draw playhead
    const playMs = dragging ? scrubMs : currentWallTime();
    if (playMs != null && playMs >= view.from && playMs <= view.to) {
      const x = HistoryCore.msToX(view, w, playMs);
      tlCtx.strokeStyle = colors.text;
      tlCtx.lineWidth = 2;
      tlCtx.beginPath();
      tlCtx.moveTo(x, 0);
      tlCtx.lineTo(x, h);
      tlCtx.stroke();

      // Draw knob at top
      tlCtx.fillStyle = colors.text;
      tlCtx.beginPath();
      tlCtx.arc(x, 8, 6, 0, Math.PI * 2);
      tlCtx.fill();
    }
    tlCtx.lineWidth = 1;

    // Draw hover line
    if (!hover.hidden && hoverX != null && hoverX >= 0 && hoverX <= w) {
      tlCtx.strokeStyle = colors.muted;
      tlCtx.lineWidth = 1;
      tlCtx.beginPath();
      tlCtx.moveTo(hoverX, 0);
      tlCtx.lineTo(hoverX, h);
      tlCtx.stroke();
    }
    tlCtx.lineWidth = 1;

    timeline.setAttribute('aria-valuenow', view.from);
    timeline.setAttribute('aria-valuemax', view.to);
  }

  function drawPlayhead(ms) {
    drawAll();
  }

  function drawPlayheadAt(w, ms) {
    const rect = timeline.getBoundingClientRect();
    const h = rect.height;
    const x = HistoryCore.msToX(view, w, ms);
    
    tlCtx.strokeStyle = '#ff6b35';
    tlCtx.lineWidth = 2;
    tlCtx.beginPath();
    tlCtx.moveTo(x, 0);
    tlCtx.lineTo(x, h);
    tlCtx.stroke();

    // Draw knob
    tlCtx.fillStyle = '#ff6b35';
    tlCtx.beginPath();
    tlCtx.arc(x, 10, 6, 0, Math.PI * 2);
    tlCtx.fill();
  }

  function drawOverview() {
    const rect = overview.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    const w = rect.width;
    const h = rect.height;

    const targetW = Math.round(w * dpr);
    const targetH = Math.round(h * dpr);
    if (ovCanvas.width !== targetW || ovCanvas.height !== targetH) {
      ovCanvas.width = targetW;
      ovCanvas.height = targetH;
      ovCtx.scale(dpr, dpr);
    }

    // Clear
    ovCtx.clearRect(0, 0, w, h);

    // Draw ranges
    const ranges = HistoryCore.ranges(segments);
    ovCtx.save();
    ovCtx.globalAlpha = 0.45;
    ovCtx.fillStyle = colors.accent;
    for (const range of ranges) {
      const x1 = ((range.start - dayFrom) / HistoryCore.DAY_MS) * w;
      const x2 = ((range.end - dayFrom) / HistoryCore.DAY_MS) * w;
      if (x2 >= 0 && x1 < w) {
        ovCtx.fillRect(x1, 2, x2 - x1, h - 4);
      }
    }
    ovCtx.restore();
    ovCtx.globalAlpha = 1;

    // Update window overlay
    const winLeft = ((view.from - dayFrom) / HistoryCore.DAY_MS) * w;
    const winWidth = ((view.to - view.from) / HistoryCore.DAY_MS) * w;
    ovWindow.style.left = winLeft + 'px';
    ovWindow.style.width = winWidth + 'px';
  }

  let filmstripTimer = null;
  let filmstripToken = 0;
  let filmstripQueue = [];
  let filmstripActiveCount = 0;
  const FILMSTRIP_CONCURRENT = 4;
  let lastFilmstripView = null;
  let lastFilmstripWidth = null;

  function scheduleFilmstrip() {
    if (filmstripTimer) clearTimeout(filmstripTimer);
    filmstripTimer = setTimeout(() => {
      loadFilmstrip();
    }, 250);
  }

  async function loadFilmstrip() {
    const rect = filmstrip.getBoundingClientRect();
    const w = rect.width;

    // Skip if view and width unchanged
    const viewKey = `${view.from}:${view.to}:${cam}:${tier}`;
    if (lastFilmstripView === viewKey && lastFilmstripWidth === w) {
      return;
    }

    const myToken = ++filmstripToken;
    lastFilmstripView = viewKey;
    lastFilmstripWidth = w;

    filmstrip.innerHTML = '';
    filmstripQueue = [];
    filmstripActiveCount = 0;

    if (w <= 0) return;

    const count = Math.floor(w / 96);
    if (count <= 0) return;

    const step = (view.to - view.from) / count;

    for (let i = 0; i < count; i++) {
      const ms = view.from + i * step + step / 2;
      const slot = document.createElement('button');
      slot.type = 'button';
      slot.className = 'filmstrip-slot';
      slot.style.flex = '1 1 0';
      slot.dataset.ms = ms;

      // Check if there's a recording at this time
      const idx = HistoryCore.indexAt(segments, ms);
      if (idx === -1 || !segments[idx] || ms < segments[idx].start_ms || ms >= segments[idx].end_ms) {
        slot.classList.add('empty');
        slot.disabled = true;
      }

      const hh = String(new Date(ms).getHours()).padStart(2, '0');
      const mm = String(new Date(ms).getMinutes()).padStart(2, '0');
      slot.setAttribute('aria-label', `Jump to ${hh}:${mm}`);

      slot.addEventListener('click', () => {
        if (!slot.disabled) {
          seekTo(ms, { play: playing });
        }
      });

      filmstrip.appendChild(slot);
      filmstripQueue.push({ ms, slot, token: myToken });
    }

    processFilmstripQueue();
  }

  async function processFilmstripQueue() {
    while (filmstripQueue.length > 0) {
      const token = filmstripQueue[0]?.token;
      if (token !== filmstripToken) return;

      const batch = filmstripQueue.splice(0, FILMSTRIP_CONCURRENT);
      await Promise.all(batch.map(async (item) => {
        await loadFilmstripThumb(item.ms, item.slot, item.token);
      }));
    }
  }

  async function loadFilmstripThumb(ms, slot, token) {
    if (token !== filmstripToken) return;
    if (slot.classList.contains('empty')) return;

    let objUrl = await getThumb(ms);
    if (token !== filmstripToken) return;

    if (objUrl === null) {
      await HC.sleep(1500);
      if (token !== filmstripToken) return;
      objUrl = await getThumb(ms);
      if (token !== filmstripToken) return;
    }

    if (objUrl) {
      const img = document.createElement('img');
      img.src = objUrl;
      img.style.width = '100%';
      img.style.height = '100%';
      img.style.objectFit = 'cover';
      slot.appendChild(img);

      // Add time caption
      const caption = document.createElement('span');
      caption.className = 'filmstrip-caption';
      const hh = String(new Date(ms).getHours()).padStart(2, '0');
      const mm = String(new Date(ms).getMinutes()).padStart(2, '0');
      caption.textContent = `${hh}:${mm}`;
      slot.appendChild(caption);
    }
  }

  function updateURL() {
    const params = new URLSearchParams();
    params.set('cam', cam);
    params.set('tier', tier);
    params.set('date', localDate(dayFrom));
    const t = currentWallTime();
    if (t != null) params.set('t', Math.round(t));
    history.replaceState(null, '', '?' + params.toString());
  }

  function updateViewLabel() {
    const from = new Date(view.from);
    const to = new Date(view.to);
    const weekdays = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

    const fromStr = `${weekdays[from.getDay()]}, ${months[from.getMonth()]} ${from.getDate()}`;
    const hh = String(from.getHours()).padStart(2, '0');
    const mm = String(from.getMinutes()).padStart(2, '0');
    const fromTime = `${hh}:${mm}`;

    const hh2 = String(to.getHours()).padStart(2, '0');
    const mm2 = String(to.getMinutes()).padStart(2, '0');
    const isMidnightNext = to.getHours() === 0 && to.getMinutes() === 0 && to.getDate() !== from.getDate();
    const toTime = isMidnightNext ? '24:00' : `${hh2}:${mm2}`;

    viewLabel.textContent = `${fromStr} · ${fromTime} – ${toTime}`;
  }

  function updatePresetButtons() {
    const span = view.to - view.from;
    const presets = {
      86400000: '24h',
      21600000: '6h',
      3600000: '1h',
      600000: '10m',
    };

    document.querySelectorAll('.editor-controls [data-span]').forEach(btn => {
      const btnSpan = Number(btn.dataset.span);
      if (btnSpan === span) {
        btn.classList.add('active');
      } else {
        btn.classList.remove('active');
      }
    });
  }

  function updateAll() {
    updateClock();
    updateViewLabel();
    updatePresetButtons();
    drawTimeline();
  }

  function updateClock() {
    const ms = dragging ? scrubMs : currentWallTime();
    if (ms != null) {
      clockEl.textContent = HC.fmtClock(ms);
      stageTime.textContent = HC.fmtClock(ms);
    } else {
      clockEl.textContent = '';
      stageTime.textContent = '';
    }
  }

  let lastTickPlayMs = null;
  let lastTickViewFrom = null;
  let lastTickViewTo = null;
  let lastTickHoverX = null;
  let lastTickSegmentsLen = null;
  let lastTickSegmentsRef = null;
  let tickRAF = null;

  function tick() {
    const playMs = dragging ? scrubMs : currentWallTime();
    const viewFrom = view.from;
    const viewTo = view.to;
    const currentHoverX = hover.hidden ? null : hoverX;
    const segmentsLen = segments.length;

    // Check if anything changed
    const playChanged = playMs !== lastTickPlayMs;
    const viewChanged = viewFrom !== lastTickViewFrom || viewTo !== lastTickViewTo;
    const hoverChanged = currentHoverX !== lastTickHoverX;
    const segmentsChanged = segmentsLen !== lastTickSegmentsLen || segments !== lastTickSegmentsRef;

    if (playChanged || viewChanged || hoverChanged || segmentsChanged) {
      updateClock();
      updateViewLabel();
      updatePresetButtons();
      drawTimeline();

      lastTickPlayMs = playMs;
      lastTickViewFrom = viewFrom;
      lastTickViewTo = viewTo;
      lastTickHoverX = currentHoverX;
      lastTickSegmentsLen = segmentsLen;
      lastTickSegmentsRef = segments;

      // Pan to keep playhead visible while playing
      if (playing && !dragging && playMs != null) {
        if (playMs < viewFrom || playMs > viewTo) {
          const span = viewTo - viewFrom;
          const targetFrom = playMs - span * 0.1;
          view = HistoryCore.pan({ from: targetFrom, to: targetFrom + span }, 0, dayFrom);
          scheduleFilmstrip();
          updateURL();
        }
      }
    }

    tickRAF = requestAnimationFrame(tick);
  }

  // Start
  init();
  tick();
})();