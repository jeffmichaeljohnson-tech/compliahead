/**
 * CompliAhead Zero-Inline Mobile PWA Verification Logic (`pwa.js`).
 * Camera-less quorum: passkey assertion, measured microphone energy, and a Security Orb trace, with optional
 * chroma evidence. It measures no face or lip liveness and does not recognize speech.
 */

(function () {
  "use strict";

  let activeChallenge = null;
  let csrfToken = "";
  let challengeOpenedAt = 0;
  let mediaStream = null;

  function setSafeText(id, value) {
    const el = document.getElementById(id);
    if (el) {
      el.textContent = String(value);
    }
  }

  function updateDwellBadge() {
    const badge = document.getElementById("pwa-dwell-badge");
    if (!badge) return;
    if (!activeChallenge || challengeOpenedAt <= 0) {
      badge.className = "status-badge dwell-hold";
      badge.textContent = "Dwell: Mint challenge first";
      return;
    }
    const elapsed = Math.max(0, Math.round(performance.now() - challengeOpenedAt));
    if (elapsed >= 1500) {
      badge.className = "status-badge dwell-ready";
      badge.textContent = "Dwell: " + elapsed + "ms (READY >=1500ms)";
    } else {
      badge.className = "status-badge dwell-hold";
      badge.textContent = "Dwell: " + elapsed + "ms (HOLD >=1500ms)";
    }
  }

  setInterval(updateDwellBadge, 100);

  const HEX64_RE = /^[0-9a-f]{64}$/;

  /**
   * The portal is this page's own origin: it must be https, or http on a loopback host. Returns "" when allowed.
   * This catches a portal started on the wrong address. It cannot protect a page that was itself served over remote
   * cleartext HTTP, because anyone on that network path can replace this script before it runs.
   */
  function endpointRefusal() {
    const signals = window.CompliAheadCameraless;
    if (!signals || typeof signals.isLoopbackOrHttpsUrl !== "function") return "Camera-less signal module did not load.";
    const origin = window.location ? String(window.location.origin || "") : "";
    return signals.isLoopbackOrHttpsUrl(origin) ? "" : "Refused: the portal must use HTTPS, or HTTP on this device's loopback address.";
  }

  /** Shows the diff digest a challenge is bound to, as text only. */
  function renderChallengeBinding(node, challenge) {
    if (!node) return;
    const digest = challenge && typeof challenge.diff_sha256 === "string" ? challenge.diff_sha256 : "";
    const line = document.createElement("code");
    if (HEX64_RE.test(digest)) {
      line.textContent = "Bound diff SHA-256: " + digest;
    } else {
      line.textContent = digest ? "Diff SHA-256 malformed: not shown" : "No diff SHA-256 bound to this challenge";
    }
    node.appendChild(line);
  }

  /**
   * A same-origin absolute path such as "/api/x". Browsers drop tabs and newlines and read "\" as "/" before resolving,
   * so "/\t/host" would become "//host": any of those characters is refused, and the resolved origin must equal this page's.
   */
  function isSameOriginPath(value) {
    if (typeof value !== "string" || !/^\/(?!\/)/.test(value) || /[\u0000-\u001f\u007f\\]/.test(value)) return false;
    try {
      return new URL(value, window.location.href).origin === window.location.origin;
    } catch (err) {
      return false;
    }
  }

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

  async function loadChallenge() {
    const refused = endpointRefusal();
    if (refused) {
      setSafeText("status-log", refused);
      return;
    }
    // Forget the previous challenge first, so a refused, failed or thrown reload never leaves its binding on screen or in use.
    activeChallenge = null;
    csrfToken = "";
    challengeOpenedAt = 0;
    updateDwellBadge();
    const summaryNode = document.getElementById("challenge-summary");
    if (summaryNode) {
      while (summaryNode.firstChild) {
        summaryNode.removeChild(summaryNode.firstChild);
      }
    }
    try {
      const urlParams = new URLSearchParams(window.location ? window.location.search : "");
      const ticketParam = urlParams.get("ticket_id") || urlParams.get("t") || "";
      const targetParam = urlParams.get("semantic_target") || "PUBLISH_RELEASE";
      const joinParam = urlParams.get("challenge_id") || "";
      const qs = joinParam
        ? "challenge_id=" + encodeURIComponent(joinParam)
        : "semantic_target=" + encodeURIComponent(targetParam) + (ticketParam ? "&ticket_id=" + encodeURIComponent(ticketParam) : "");
      const res = await fetch("/api/challenge?" + qs);
      const data = await res.json();
      if (!res.ok || !data.challenge) {
        setSafeText("status-log", "Challenge request refused: " + String(data.error || res.status));
        return;
      }
      activeChallenge = data.challenge;
      csrfToken = data.csrf_token || "";
      challengeOpenedAt = performance.now();
      updateDwellBadge();

      if (summaryNode) {
        const badge = document.createElement("strong");
        const code = activeChallenge.confirm_code === undefined ? "" : " | Companion code: " + activeChallenge.confirm_code;
        badge.textContent = "Target: " + activeChallenge.semantic_target + " | Say: " + activeChallenge.spoken_intent_phrase + code;
        summaryNode.appendChild(badge);
        renderChallengeBinding(summaryNode, activeChallenge);
      }
      setSafeText("status-log", JSON.stringify(activeChallenge, null, 2));
    } catch (err) {
      setSafeText("status-log", "Error loading challenge: " + String(err));
    }
  }

  async function initCameraStream() {
    if (mediaStream) {
      return mediaStream;
    }
    if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
      try {
        mediaStream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: "user", width: { ideal: 640 }, height: { ideal: 480 } }
        });
        const vid = document.getElementById("pwa-video");
        if (vid) {
          vid.srcObject = mediaStream;
          await vid.play().catch(function () {});
        }
      } catch (e) {
        mediaStream = null;
      }
    }
    return mediaStream;
  }

  async function captureChromaFrames() {
    const stage = document.getElementById("chroma-stage");
    const video = document.getElementById("pwa-video");
    const canvas = document.getElementById("pwa-canvas");
    const ctx = canvas ? canvas.getContext("2d", { willReadFrequently: true }) : null;

    const stream = await initCameraStream();
    const colors = [
      { name: "CYAN", cls: "chroma-cyan" },
      { name: "MAGENTA", cls: "chroma-magenta" },
      { name: "YELLOW", cls: "chroma-yellow" }
    ];
    const samples = [];
    const tracks = stream ? stream.getVideoTracks() : [];
    if (!stream || tracks.length === 0) {
      if (stage) {
        stage.textContent = "Camera unavailable: Screen-Chroma liveness not captured";
      }
      return null;
    }
    const cameraLabel = tracks[0].label || "LIVE_CAMERA";

    for (let i = 0; i < colors.length; i++) {
      const c = colors[i];
      if (stage) {
        stage.classList.remove("chroma-cyan", "chroma-magenta", "chroma-yellow", "chroma-done");
        stage.classList.add(c.cls);
        stage.textContent = "Reflecting " + c.name + " on face (" + (i + 1) + "/3)...";
      }
      await new Promise(function (r) { setTimeout(r, 180); });

      if (video && ctx && video.videoWidth > 0) {
        ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
        const cx = Math.floor(canvas.width / 2) - 40;
        const cy = Math.floor(canvas.height / 2) - 40;
        const imgData = ctx.getImageData(cx, cy, 80, 80);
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
        if (stage) {
          stage.textContent = "Camera frame unavailable: Screen-Chroma liveness not captured";
        }
        return null;
      }
    }

    if (stage) {
      stage.classList.remove("chroma-cyan", "chroma-magenta", "chroma-yellow");
      stage.classList.add("chroma-done");
      stage.textContent = "3-Frame Screen-Chroma Completed (" + cameraLabel + ")";
    }

    return {
      capture_mode: "LIVE_WEBRTC",
      camera_device_label: cameraLabel,
      chroma_frames_rgb: samples
    };
  }

  async function triggerPasskeyAssertion(chB64) {
    const rawHost = window.location.hostname || "localhost";
    const rpId = (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(rawHost) || rawHost.includes(":")) ? "localhost" : rawHost;
    if (window.PublicKeyCredential && navigator.credentials && navigator.credentials.get) {
      try {
        const challengeBuf = urlSafeB64ToUint8(chB64);
        const assertion = await navigator.credentials.get({
          publicKey: {
            challenge: challengeBuf,
            rpId: rpId,
            userVerification: "required",
            timeout: 60000
          }
        });
        if (assertion) {
          return {
            credential_id: assertion.id,
            client_data_json_b64url: uint8ToUrlSafeB64(assertion.response.clientDataJSON),
            authenticator_data_b64url: uint8ToUrlSafeB64(assertion.response.authenticatorData),
            signature_b64url: uint8ToUrlSafeB64(assertion.response.signature)
          };
        }
      } catch (passkeyErr) {
        setSafeText("status-log", "Passkey assertion not completed: " + passkeyErr.message);
      }
    }
    return null;
  }

  // Sends only with a challenge loadChallenge fetched, and loadChallenge refuses an untrusted origin first.
  async function runQuorum() {
    if (!activeChallenge || challengeOpenedAt <= 0) {
      await loadChallenge();
      // A refusal or error that loadChallenge wrote stays on screen; "minted" only follows a challenge that loaded.
      if (activeChallenge) setSafeText("status-log", "Challenge minted. Review target >= 1500ms, then tap Verify Multi-Modal Quorum.");
      return;
    }

    const signals = window.CompliAheadCameraless;
    if (!signals) {
      setSafeText("status-log", "Camera-less signal module did not load.");
      return;
    }
    setSafeText("status-log", "Optional camera check, then say the phrase aloud: " + activeChallenge.spoken_intent_phrase);
    const visualEvidence = await captureChromaFrames();
    const audioEvidence = await signals.captureRms(2000);
    if (!audioEvidence) {
      setSafeText("status-log", "Quorum not submitted: microphone energy was not captured.");
      return;
    }
    setSafeText("status-log", "Press and hold on the orb, then follow it until it stops.");
    const orbCanvas = document.getElementById("pwa-orb-canvas");
    const orbTrack = orbCanvas ? await signals.traceOrb(orbCanvas, activeChallenge.orb_trajectory) : null;
    if (!orbTrack) {
      setSafeText("status-log", "Quorum not submitted: the orb trace was not completed. Tap Verify to retry.");
      return;
    }
    const realDwellMs = Math.max(0.0, Math.round((performance.now() - challengeOpenedAt) * 10) / 10);
    const webauthnAssertion = await triggerPasskeyAssertion(activeChallenge.challenge_b64url);
    if (!webauthnAssertion) {
      setSafeText("status-log", "Quorum not submitted: a completed passkey assertion is required. Tap Verify to retry.");
      return;
    }

    const hasGesture = Boolean(visualEvidence && visualEvidence.gesture_evidence);
    const livenessPath = (visualEvidence && hasGesture) ? "CAMERA_MULTIMODAL" : signals.LIVENESS_PATH;
    const quorumReq = {
      challenge_b64url: activeChallenge.challenge_b64url,
      liveness_path: livenessPath,
      ticket_id: activeChallenge.ticket_id || "",
      human_dwell_ms: realDwellMs,
      webauthn_assertion: webauthnAssertion,
      audio_evidence: audioEvidence,
      observed_orb_track: orbTrack
    };
    if (visualEvidence) {
      quorumReq.visual_evidence = Object.assign({}, visualEvidence, { observed_orb_track: orbTrack });
    }

    try {
      const res = await fetch("/api/verify-quorum", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Nomos-CSRF": csrfToken,
          "X-CompliAhead-CSRF": csrfToken
        },
        body: JSON.stringify(quorumReq)
      });
      const verdict = await res.json();
      activeChallenge = null;
      challengeOpenedAt = 0;
      updateDwellBadge();
      setSafeText("status-log", "Verification Verdict:\n" + JSON.stringify(verdict, null, 2));
    } catch (postErr) {
      setSafeText("status-log", "Verification error: " + String(postErr));
    }
  }

  // Sends only with the session token loadChallenge fetched, and loadChallenge refuses an untrusted origin first.
  async function mintWalletPass() {
    try {
      if (!csrfToken) {
        await loadChallenge();
        if (!csrfToken) return;  // loadChallenge already shows why; no request goes out without a session token
      }
      const res = await fetch("/api/wallet-pass", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Nomos-CSRF": csrfToken, "X-CompliAhead-CSRF": csrfToken },
        body: "{}"
      });
      const data = await res.json();
      if (!res.ok) {
        setSafeText("status-log", "Wallet pass refused: " + String(data.error || res.status));
        return;
      }
      const link = document.getElementById("pwa-pkpass-link");
      if (link && isSameOriginPath(data.pkpass_download_url)) {
        link.href = data.pkpass_download_url;
        link.classList.remove("is-hidden");
        link.textContent = data.apple_pkpass_pkcs7_signed ? "Download signed .pkpass" : "Download unsigned .pkpass (Apple Wallet will not import it)";
      }
      setSafeText("status-log", JSON.stringify({ serial_number: data.serial_number, pkpass_sha256: data.pkpass_sha256, apple_pkpass_pkcs7_signed: data.apple_pkpass_pkcs7_signed }, null, 2));
    } catch (err) {
      setSafeText("status-log", "Wallet pass error: " + String(err));
    }
  }

  window.CompliAheadPwa = { endpointRefusal: endpointRefusal, renderChallengeBinding: renderChallengeBinding, isSameOriginPath: isSameOriginPath };

  const btnWallet = document.getElementById("btn-wallet");
  if (btnWallet) {
    btnWallet.addEventListener("click", mintWalletPass);
  }
  const btnLoad = document.getElementById("btn-load");
  if (btnLoad) {
    btnLoad.addEventListener("click", loadChallenge);
  }
  const btnVerify = document.getElementById("btn-verify");
  if (btnVerify) {
    btnVerify.addEventListener("click", runQuorum);
  }
  document.addEventListener("DOMContentLoaded", function () {
    loadChallenge();
    if (navigator.serviceWorker && navigator.serviceWorker.register) {
      navigator.serviceWorker.register("/pwa/sw.js").catch(function () {});
    }
  });
})();
