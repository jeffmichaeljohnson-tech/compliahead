/**
 * CompliAhead camera-less signals (`cameraless.js`), shared by the PWA and Studio Tab 4.
 * Captures measured microphone energy and a pointer trace of the server's orb trajectory. Nothing here
 * substitutes a value when a sensor is missing: an unavailable signal comes back as null.
 */
(function () {
  "use strict";

  const STEP_MS = 500;
  const RADIUS = 14;
  const LOOPBACK_HOSTS = ["127.0.0.1", "localhost", "[::1]", "::1"];

  /** True for https, or http to a loopback host only. Refuses user info, other schemes and unparsable input. */
  function isLoopbackOrHttpsUrl(raw) {
    if (typeof URL !== "function") return false;
    let parsed;
    try {
      parsed = new URL(String(raw));
    } catch (err) {
      return false;
    }
    if (parsed.username || parsed.password || !parsed.hostname) return false;
    if (parsed.protocol === "https:") return true;
    return parsed.protocol === "http:" && LOOPBACK_HOSTS.indexOf(parsed.hostname.toLowerCase()) !== -1;
  }

  async function captureRms(durationMs, onSample) {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx || !navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) return null;
    let stream = null;
    let ctx = null;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      ctx = new AudioCtx();
      const analyser = ctx.createAnalyser();
      analyser.fftSize = 256;
      ctx.createMediaStreamSource(stream).connect(analyser);
      const data = new Uint8Array(analyser.frequencyBinCount);
      const count = Math.max(8, Math.floor((durationMs || 2000) / 100));
      const series = [];
      for (let i = 0; i < count; i++) {
        await new Promise(function (r) { setTimeout(r, 100); });
        analyser.getByteTimeDomainData(data);
        let sum = 0;
        for (let j = 0; j < data.length; j++) {
          const norm = (data[j] - 128) / 128;
          sum += norm * norm;
        }
        const rms = Math.round(Math.sqrt(sum / data.length) * 1000) / 1000;
        series.push(rms);
        if (typeof onSample === "function") onSample(rms, i + 1, count);
      }
      return { mode: "LIVE_WEBAUDIO", audio_rms_series: series };
    } catch (err) {
      return null;
    } finally {
      if (stream) stream.getTracks().forEach(function (t) { t.stop(); });
      if (ctx) ctx.close().catch(function () {});
    }
  }

  function drawDot(ctx, canvas, point, fill) {
    ctx.fillStyle = fill;
    ctx.beginPath();
    ctx.arc(point.x * canvas.width, point.y * canvas.height, RADIUS, 0, Math.PI * 2);
    ctx.fill();
  }

  /** Resolves with one pointer sample per trajectory point, or null if the pointer was never held down. */
  function traceOrb(canvas, trajectory, onStep) {
    return new Promise(function (resolve) {
      const ctx = canvas.getContext("2d");
      const pointer = { x: 0, y: 0, down: false, everDown: false };
      const track = [];
      let index = -1;
      let timer = null;

      function locate(ev) {
        const rect = canvas.getBoundingClientRect();
        pointer.x = Math.max(0, Math.min(1, (ev.clientX - rect.left) / rect.width));
        pointer.y = Math.max(0, Math.min(1, (ev.clientY - rect.top) / rect.height));
      }
      function onDown(ev) {
        pointer.down = true;
        pointer.everDown = true;
        locate(ev);
      }
      function onMove(ev) { if (pointer.down) locate(ev); }
      function onUp() { pointer.down = false; }
      function finish(result) {
        clearInterval(timer);
        canvas.removeEventListener("pointerdown", onDown);
        canvas.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        resolve(result);
      }
      function advance() {
        if (index >= 0) {
          if (!pointer.down) {
            finish(null);
            return;
          }
          track.push({ x: Math.round(pointer.x * 10000) / 10000, y: Math.round(pointer.y * 10000) / 10000 });
        }
        index += 1;
        if (index >= trajectory.length) {
          finish(track);
          return;
        }
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        drawDot(ctx, canvas, trajectory[index], "#38bdf8");
        if (typeof onStep === "function") onStep(index + 1, trajectory.length);
      }

      canvas.addEventListener("pointerdown", onDown);
      canvas.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      drawDot(ctx, canvas, trajectory[0], "#38bdf8");
      const startWait = setInterval(function () {
        if (pointer.down) {
          clearInterval(startWait);
          advance();
          timer = setInterval(advance, STEP_MS);
        }
      }, 50);
      setTimeout(function () {
        if (!pointer.everDown) {
          clearInterval(startWait);
          finish(null);
        }
      }, 20000);
    });
  }

  window.CompliAheadCameraless = { captureRms: captureRms, traceOrb: traceOrb, isLoopbackOrHttpsUrl: isLoopbackOrHttpsUrl, LIVENESS_PATH: "CAMERALESS" };
})();
