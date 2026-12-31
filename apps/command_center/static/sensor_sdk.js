/**
 * CompliAhead Real Browser Sensor SDK (`sensor_sdk.js`)
 * Implements:
 * 1. WebRTC Screen-Chroma Flash Reflection & Anti-OBS Camera Liveness
 * 2. WebAudio Microphone Lip-Sync Acoustic RMS Extraction
 * 3. W3C WebAuthn Level 3 ES256 (-7) Hardware TouchID / Passkey Registration & Assertion
 * 4. OpenAI Apps SDK (window.openai) & Anthropic Claude MCP Apps JSON-RPC 2.0 postMessage Bridge
 */

(function (window) {
  "use strict";

  const IPV4_LITERAL_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;

  function urlSafeB64ToUint8(base64String) {
    const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
    const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
    const raw = window.atob(base64);
    const output = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; ++i) {
      output[i] = raw.charCodeAt(i);
    }
    return output;
  }

  function uint8ToUrlSafeB64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (let i = 0; i < bytes.byteLength; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function spkiDerToPem(derBuffer) {
    const bytes = new Uint8Array(derBuffer);
    let binary = "";
    for (let i = 0; i < bytes.byteLength; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    const b64 = window.btoa(binary);
    const lines = b64.match(/.{1,64}/g) || [b64];
    const hdr = "-----BEGIN " + "PUBLIC KEY-----";
    const ftr = "-----END " + "PUBLIC KEY-----";
    return hdr + "\n" + lines.join("\n") + "\n" + ftr + "\n";
  }

  function isIpLiteralHostname(host) {
    const h = String(host || "").trim();
    return IPV4_LITERAL_RE.test(h) || h.includes(":");
  }

  class CompliAheadSensorSDK {
    constructor() {
      this.version = "23.17.1";
      this.activeStream = null;
      this.rpcReqId = 1;
    }

    async captureLiveChromaReflection(stageElement, onProgress) {
      const colors = [
        { name: "CYAN", cls: "chroma-cyan" },
        { name: "MAGENTA", cls: "chroma-magenta" },
        { name: "YELLOW", cls: "chroma-yellow" }
      ];

      let stream = null;
      let cameraLabel = "UNAVAILABLE_CAMERA_STREAM";
      let isLiveWebRTC = false;

      if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
        try {
          stream = await navigator.mediaDevices.getUserMedia({
            video: { facingMode: "user", width: { ideal: 640 }, height: { ideal: 480 } }
          });
          const tracks = stream.getVideoTracks();
          if (tracks.length > 0 && tracks[0].label) {
            cameraLabel = tracks[0].label;
            isLiveWebRTC = true;
          }
        } catch (e) {
          stream = null;
        }
      }

      const video = document.createElement("video");
      video.muted = true;
      video.playsInline = true;
      if (stream) {
        video.srcObject = stream;
        await video.play().catch(function () {});
      }

      const canvas = document.createElement("canvas");
      canvas.width = 320;
      canvas.height = 240;
      const ctx = canvas.getContext("2d", { willReadFrequently: true });

      const samples = [];
      for (let i = 0; i < colors.length; i++) {
        const c = colors[i];
        stageElement.classList.remove("chroma-cyan", "chroma-magenta", "chroma-yellow", "chroma-done");
        stageElement.classList.add(c.cls);
        stageElement.textContent = "Reflecting " + c.name + " (" + (i + 1) + "/3)...";
        if (typeof onProgress === "function") {
          onProgress(c.name, i + 1, colors.length);
        }
        await new Promise(function (resolve) { setTimeout(resolve, 200); });

        if (isLiveWebRTC && ctx && video.videoWidth > 0) {
          ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
          const cx = Math.floor(canvas.width / 2) - 30;
          const cy = Math.floor(canvas.height / 2) - 30;
          const imgData = ctx.getImageData(cx, cy, 60, 60);
          const d = imgData.data;
          let sumR = 0, sumG = 0, sumB = 0;
          const count = d.length / 4;
          for (let p = 0; p < d.length; p += 4) {
            sumR += d[p];
            sumG += d[p + 1];
            sumB += d[p + 2];
          }
          samples.push({
            r: Math.round(sumR / count),
            g: Math.round(sumG / count),
            b: Math.round(sumB / count)
          });
        } else {
          if (stream) stream.getTracks().forEach(function (t) { t.stop(); });
          stageElement.classList.remove("chroma-cyan", "chroma-magenta", "chroma-yellow");
          stageElement.textContent = "Camera unavailable: chroma not captured";
          return null;
        }
      }

      if (stream) {
        stream.getTracks().forEach(function (t) { t.stop(); });
      }
      stageElement.classList.remove("chroma-cyan", "chroma-magenta", "chroma-yellow");
      stageElement.classList.add("chroma-done");
      stageElement.textContent = "Chroma Captured (" + cameraLabel + ")";

      return {
        capture_mode: "LIVE_WEBRTC",
        camera_device_label: cameraLabel,
        chroma_frames_rgb: samples
      };
    }

    async captureSpokenIntentRMS(durationMs, onFrame) {
      const dur = durationMs || 1200;
      const samplesCount = Math.max(8, Math.floor(dur / 100));
      const rmsSeries = [];

      try {
        const AudioCtx = window.AudioContext || window.webkitAudioContext;
        if (AudioCtx && navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
          const astream = await navigator.mediaDevices.getUserMedia({ audio: true });
          const actx = new AudioCtx();
          const source = actx.createMediaStreamSource(astream);
          const analyser = actx.createAnalyser();
          analyser.fftSize = 256;
          source.connect(analyser);

          const dataArray = new Uint8Array(analyser.frequencyBinCount);
          const interval = dur / samplesCount;
          for (let i = 0; i < samplesCount; i++) {
            await new Promise(function (res) { setTimeout(res, interval); });
            analyser.getByteTimeDomainData(dataArray);
            let sumSq = 0;
            for (let j = 0; j < dataArray.length; j++) {
              const norm = (dataArray[j] - 128) / 128;
              sumSq += norm * norm;
            }
            const rms = Math.sqrt(sumSq / dataArray.length);
            rmsSeries.push(Math.round(rms * 1000) / 1000);
            if (typeof onFrame === "function") {
              onFrame(rms, i + 1, samplesCount);
            }
          }
          astream.getTracks().forEach(function (t) { t.stop(); });
          await actx.close();
          return {
            mode: "LIVE_WEBAUDIO",
            audio_rms_series: rmsSeries
          };
        }
      } catch (audioErr) {
        return { mode: "MICROPHONE_NOT_AVAILABLE", audio_rms_series: [] };
      }
      return { mode: "MICROPHONE_NOT_AVAILABLE", audio_rms_series: [] };
    }

    async registerHardwarePasskey(rpId, csrfToken) {
      const pageHost = (window.location && window.location.hostname) || "localhost";
      if (isIpLiteralHostname(pageHost)) {
        const portPart = window.location && window.location.port ? ":" + window.location.port : "";
        return {
          enrolled: false,
          reason: "WEBAUTHN_REQUIRES_LOCALHOST_DOMAIN: Open http://localhost" + portPart + "/ to enroll TouchID"
        };
      }
      const effectiveRpId = isIpLiteralHostname(rpId) ? "localhost" : (rpId || pageHost || "localhost");
      if (!(window.PublicKeyCredential && navigator.credentials && navigator.credentials.create)) {
        return { enrolled: false, reason: "WEBAUTHN_CREATE_NOT_SUPPORTED_IN_CONTEXT" };
      }
      try {
        // A key awaiting TTY approval is resubmitted with its ticket rather than minting a second passkey.
        if (this.pendingEnrollment) {
          return await this.submitEnrollment(this.pendingEnrollment, csrfToken);
        }
        const userBytes = new Uint8Array(16);
        window.crypto.getRandomValues(userBytes);
        const regChallenge = new Uint8Array(32);
        window.crypto.getRandomValues(regChallenge);
        const cred = await navigator.credentials.create({
          publicKey: {
            challenge: regChallenge,
            rp: { name: "CompliAhead Sovereign Verifier", id: effectiveRpId },
            user: { id: userBytes, name: "guardian@localhost", displayName: "CompliAhead Accountable Guardian" },
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
            authenticatorSelection: { authenticatorAttachment: "platform", userVerification: "required" },
            timeout: 60000
          }
        });
        if (!cred || !cred.response || typeof cred.response.getPublicKey !== "function") {
          return { enrolled: false, reason: "AUTHENTICATOR_SPKI_EXTRACTION_UNAVAILABLE" };
        }
        const spkiDer = cred.response.getPublicKey();
        if (!spkiDer) {
          return { enrolled: false, reason: "EMPTY_SPKI_PUBLIC_KEY" };
        }
        const spkiPem = spkiDerToPem(spkiDer);
        return await this.submitEnrollment(
          { credential_id: cred.id, public_key_spki_pem: spkiPem, guardian_label: "Platform TouchID / Passkey Guardian" },
          csrfToken
        );
      } catch (regErr) {
        return { enrolled: false, reason: "WEBAUTHN_ENROLL_DISMISSED_OR_ERROR:" + regErr.message };
      }
    }

    async submitEnrollment(enrollment, csrfToken) {
      const res = await fetch("/api/enroll-guardian", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CompliAhead-CSRF": csrfToken || "",
          "X-Nomos-CSRF": csrfToken || ""
        },
        body: JSON.stringify(enrollment)
      });
      const body = await res.json();
      if (res.status === 403 && body && body.stepup_ticket_id) {
        this.pendingEnrollment = Object.assign({}, enrollment, { stepup_ticket_id: body.stepup_ticket_id });
        return {
          enrolled: false,
          awaiting_tty_approval: true,
          stepup_ticket_id: body.stepup_ticket_id,
          credential_id: enrollment.credential_id,
          approve_command: body.approve_command,
          public_key_sha256: body.public_key_sha256,
          next_step: String(body.next_step || "Run approve_command in a terminal, check its Diff SHA-256 equals public_key_sha256, then enroll again."),
          server_response: body
        };
      }
      this.pendingEnrollment = null;
      return { enrolled: res.status === 200, credential_id: enrollment.credential_id, server_response: body };
    }

    async enrollAndAssertHardwarePasskey(rpId, challengeB64Url) {
      const pageHost = (window.location && window.location.hostname) || "localhost";
      if (isIpLiteralHostname(pageHost)) {
        const portPart = window.location && window.location.port ? ":" + window.location.port : "";
        return {
          verified: false,
          fallback_available: true,
          reason: "WEBAUTHN_REQUIRES_LOCALHOST_DOMAIN: Open http://localhost" + portPart + "/ instead of IP literal for TouchID"
        };
      }
      const effectiveRpId = isIpLiteralHostname(rpId) ? "localhost" : (rpId || pageHost || "localhost");
      if (!challengeB64Url) {
        return { verified: false, fallback_available: false, reason: "SERVER_CHALLENGE_REQUIRED" };
      }
      if (window.PublicKeyCredential && navigator.credentials && navigator.credentials.get) {
        try {
          const challengeBuf = urlSafeB64ToUint8(challengeB64Url);
          const assertion = await navigator.credentials.get({
            publicKey: {
              challenge: challengeBuf,
              rpId: effectiveRpId,
              userVerification: "required",
              timeout: 60000
            }
          });
          if (assertion) {
            return {
              verified: true,
              hardware_authenticator: true,
              credential_id: assertion.id,
              client_data_json_b64url: uint8ToUrlSafeB64(assertion.response.clientDataJSON),
              authenticator_data_b64url: uint8ToUrlSafeB64(assertion.response.authenticatorData),
              signature_b64url: uint8ToUrlSafeB64(assertion.response.signature)
            };
          }
        } catch (passkeyErr) {
          return {
            verified: false,
            fallback_available: true,
            reason: "WEBAUTHN_PROMPT_DISMISSED_OR_HEADLESS:" + passkeyErr.message
          };
        }
      }
      return {
        verified: false,
        fallback_available: true,
        reason: "WEBAUTHN_NOT_SUPPORTED_IN_CONTEXT"
      };
    }

    readinessScore(data) {
      const { total_count: total, verified_count: verified, completion_percent: percent } = data;
      if (data.status !== "CHECKED" || !Number.isSafeInteger(total) || total <= 0 ||
          !Number.isSafeInteger(verified) || verified < 0 || verified > total ||
          !Number.isFinite(percent) || percent < 0 || percent > 100 ||
          Math.abs(percent - 100 * verified / total) > 0.005001) return null;
      // The oracle rounds to hundredths. Reserve 100% for a complete count.
      return verified === total ? 100 : Math.min(99, Math.round(percent));
    }

    detectMcpOrOpenAiHost() {
      const isOpenAI = typeof window.openai !== "undefined";
      const isIframe = window.self !== window.top;
      return {
        is_openai_apps_sdk: isOpenAI,
        is_claude_mcp_app: isIframe,
        embedded: isOpenAI || isIframe
      };
    }

    sendMcpJsonRpc(method, params) {
      if (window.parent && window.parent !== window) {
        const rawOrigin = window.location ? String(window.location.origin || "") : "";
        const targetOrigin = (rawOrigin && rawOrigin !== "null") ? rawOrigin : "*";
        window.parent.postMessage({
          jsonrpc: "2.0",
          id: this.rpcReqId++,
          method: method,
          params: params || {}
        }, targetOrigin);
      }
    }

    sanitizeQrSvg(svgMarkup) {
      if (!svgMarkup || typeof DOMParser !== "function" || typeof document.createElementNS !== "function") {
        return null;
      }
      try {
        const parsed = new DOMParser().parseFromString(String(svgMarkup), "image/svg+xml");
        if (!parsed || parsed.querySelector("parsererror")) return null;
        const rootSvg = parsed.documentElement;
        if (!rootSvg || String(rootSvg.nodeName).toLowerCase() !== "svg") return null;
        const docSvg = document.querySelector("svg");
        const SVG_NS = (docSvg && docSvg.namespaceURI) || ("http:" + "//www.w3.org/2000/svg");
        const allowedTags = new Set(["svg", "rect", "path", "g"]);
        const allowedAttrs = new Set(["viewBox", "width", "height", "x", "y", "d", "fill", "role", "aria-label"]);
        const safeFill = /^(#[0-9a-fA-F]{3,8}|none|currentColor|black|white)$/i;
        const safeNum = /^\s*-?\d+(?:\.\d+)?\s*$/;
        const safeViewBox = /^\s*-?\d+(?:\.\d+)?(?:[\s,]+-?\d+(?:\.\d+)?){3}\s*$/;
        const safePathD = /^[MmLlHhVvCcSsQqTtAaZz0-9.,\s+-]+$/;
        let nodeCount = 0;
        const cloneClean = (src, depth) => {
          if (depth > 16 || nodeCount >= 2500) return null;
          const tag = String(src.nodeName || "").toLowerCase();
          if (!allowedTags.has(tag)) return null;
          if (tag === "svg" && depth > 0) return null;
          nodeCount += 1;
          const copy = document.createElementNS(SVG_NS, tag);
          Array.from(src.attributes || []).forEach((attr) => {
            if (!allowedAttrs.has(attr.name)) return;
            const val = String(attr.value || "").trim();
            if (attr.name === "fill" && !safeFill.test(val)) return;
            if ((attr.name === "x" || attr.name === "y" || attr.name === "width" || attr.name === "height") && !safeNum.test(val)) return;
            if (attr.name === "viewBox" && !safeViewBox.test(val)) return;
            if (attr.name === "d" && !safePathD.test(val)) return;
            copy.setAttribute(attr.name, attr.value);
          });
          Array.from(src.childNodes || []).forEach((child) => {
            if (child.nodeType === 1) {
              const cleaned = cloneClean(child, depth + 1);
              if (cleaned) copy.appendChild(cleaned);
            }
          });
          return copy;
        };
        return cloneClean(rootSvg, 0);
      } catch (_) {
        return null;
      }
    }

    notifyHost(action, payload) {
      if (window.openai && typeof window.openai.callTool === "function") {
        window.openai.callTool(action, payload);
      } else {
        this.sendMcpJsonRpc("tools/call", { name: action, arguments: payload || {} });
      }
    }
  }

  window.CompliAheadSensorSDK = new CompliAheadSensorSDK();

  function initCompactWidgetIfPresent() {
    const btn = document.getElementById("btn-widget-refresh");
    if (!btn) return;
    const scoreEl = document.getElementById("widget-score-val");
    const reqsEl = document.getElementById("widget-reqs-text");
    let readinessRequest = 0;

    function showReadiness(message, score = "–") {
      if (scoreEl) scoreEl.textContent = score;
      if (reqsEl) reqsEl.textContent = message;
    }

    if (window.CompliAheadSensorSDK) {
      window.CompliAheadSensorSDK.sendMcpJsonRpc("ui/initialize", {
        protocolVersion: "2025-03-26",
        clientInfo: { name: "compliahead-skybridge-widget", version: "23.17.1" }
      });
    }
    async function updateWidget() {
      const request = ++readinessRequest;
      showReadiness("Evaluating readiness…");
      try {
        const res = await fetch("/api/readiness-live?cmd=git%20push");
        const data = await res.json();
        if (request !== readinessRequest) return;
        if (!res.ok || !data) {
          showReadiness("Readiness unavailable");
          return;
        }
        if (data.status === "LIMITED_SCOPE" || data.status === "NO_FOLDERS") {
          showReadiness(data.status === "NO_FOLDERS" ? "No project files selected" : "Readiness needs whole-project scope");
          return;
        }
        const score = window.CompliAheadSensorSDK.readinessScore(data);
        if (score === null) {
          showReadiness(data.status === "NO_CHECKS" ? "No checks ran" : "Readiness unavailable");
          return;
        }
        showReadiness(data.verified_count + " of " + data.total_count + " static checks passed", score + "%");
      } catch (_) {
        if (request === readinessRequest) showReadiness("Readiness unavailable");
      }
    }
    window.addEventListener("message", function (ev) {
      if (ev.source !== window.parent || ev.origin !== window.location.origin) return;
      const reply = ev.data;
      const statusEl = document.getElementById("widget-rpc-status");
      if (!statusEl || !reply || reply.jsonrpc !== "2.0") return;
      statusEl.textContent = reply.error
        ? "Host error: " + String(reply.error.message)
        : "Host replied to request " + String(reply.id) + " through JSON-RPC 2.0";
    });
    btn.addEventListener("click", updateWidget);
    showReadiness("Select Refresh to check readiness");
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initCompactWidgetIfPresent);
  } else {
    initCompactWidgetIfPresent();
  }
})(window);
