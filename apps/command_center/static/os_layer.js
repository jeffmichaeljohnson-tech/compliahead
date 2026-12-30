'use strict';
(() => {
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const getAttr = (el, name) => (el ? el.getAttribute(name) : null);
  const setAttr = (el, name, val) => { if (el) el.setAttribute(name, String(val)); };
  const setHidden = (el, hide) => {
    if (!el) return;
    const flag = Boolean(hide);
    el.hidden = flag;
    if (flag) el.setAttribute('hidden', '');
    else el.removeAttribute('hidden');
  };
  const isHidden = (el) => !el || Boolean(el.hidden) || getAttr(el, 'hidden') !== null;
  const clearNode = (el) => {
    if (!el) return;
    while (el.firstChild) el.removeChild(el.firstChild);
  };
  const navigateTo = (url) => {
    if (typeof window.location.assign === 'function') window.location.assign(url);
    else window.location.href = url;
  };

  // Companion pairing link guard (`#watch-pwa-link`). Accepted: a same-origin `/pwa/` path; a `/pwa/` path on a cleartext
  // loopback origin (localhost, 127.0.0.1, [::1], any port); the TLS universal verify link on exactly compliahead.org under
  // /verify. Refused: any other scheme (javascript:, data:, ...), cleartext to a non-loopback host, other TLS hosts,
  // protocol-relative `//` forms, an absolute URL without `//` after its scheme (the link would resolve it against the
  // page instead), `@` and backslashes anywhere, whitespace or control characters, and dot or encoded-slash path segments.
  const PAIRING_LOOPBACK_HOSTS = Object.freeze(['localhost', '127.0.0.1', '[::1]']);
  const PAIRING_VERIFY_HOST = 'compliahead.org';
  const isSafeCompanionPairingUrl = (rawUrl) => {
    if (typeof rawUrl !== 'string' || !rawUrl || rawUrl.length > 2048) return false;
    if (/[\\@\s\u0000-\u001f\u007f]/.test(rawUrl)) return false;
    if (rawUrl.charAt(0) === '/') {
      const path = rawUrl.split(/[?#]/)[0];
      return path.startsWith('/pwa/') && !/%2e|%2f|%5c/i.test(path) && !path.split('/').some((seg) => seg === '.' || seg === '..');
    }
    if (typeof URL !== 'function') return false;
    let url;
    try {
      url = new URL(rawUrl);
    } catch (_err) {
      return false;
    }
    if (rawUrl.slice(url.protocol.length, url.protocol.length + 2) !== '//') return false;
    if (url.username || url.password) return false;
    if (url.protocol === 'http:') {
      return PAIRING_LOOPBACK_HOSTS.includes(url.hostname) && url.pathname.startsWith('/pwa/') && !/%2f|%5c/i.test(url.pathname);
    }
    if (url.protocol !== 'https:' || url.hostname !== PAIRING_VERIFY_HOST || url.port !== '') return false;
    const verifyPath = url.pathname === '/verify' || url.pathname.startsWith('/verify/');
    return verifyPath && !/%2f|%5c|\/\//i.test(url.pathname);
  };
  window.CompliAheadPairingGuard = Object.freeze({ isSafeCompanionPairingUrl });

  const queryParams = new URLSearchParams(window.location.search || '');
  const isTauriPopover = queryParams.get('host') === 'tauri';
  const isTauriStudio = !isTauriPopover && Boolean(window.__TAURI_INTERNALS__);
  if (isTauriPopover) {
    setAttr(document.documentElement, 'data-host', 'tauri-native');
    setAttr(document.body, 'data-host', 'tauri-native');
  } else if (isTauriStudio) {
    setAttr(document.documentElement, 'data-host', 'tauri-studio');
    setAttr(document.body, 'data-host', 'tauri-studio');
  }

  const RELEASE_KINDS = Object.freeze([
    'evaluating', 'blocked', 'ready_for_review', 'authorizing', 'authorized',
    'executing', 'execution_failed', 'executed', 'receipt_issued'
  ]);
  const RELEASE_COPY = Object.freeze({
    evaluating: 'Evaluating the current artifact and policy snapshot.',
    blocked: 'A condition prevents safe review or execution.',
    ready_for_review: 'Ready for human review; no authorization performed.',
    authorizing: 'Awaiting a bound passkey assertion and paired-device confirmation.',
    authorized: 'Authorization accepted for the bound release snapshot.',
    executing: 'Recording local release gate verification.',
    execution_failed: 'Gate execution failed; no receipt was issued.',
    executed: 'Gate verification recorded; preparing receipt.',
    receipt_issued: 'Local gate receipt issued; legal conformity not claimed.'
  });
  const EVIDENCE_DEFAULTS = Object.freeze({
    ropa: {
      title: 'GDPR Record of Processing',
      kicker: 'GDPR / ROPA',
      subtitle: 'Selected processing activities with linked local sources.',
      description: 'Processing-activities draft assembled from local workspace observations. Confirm accuracy, scope, and lawful basis before relying on it.',
      scope: 'GDPR Art. 30',
      source: '01_AI_SYSTEM_INVENTORY_AND_GDPR_ROPA.json',
      revision: 'Local binder'
    },
    sbom: {
      title: 'AI Software Bill of Materials',
      kicker: 'SPDX 3.0 / AI-SBOM',
      subtitle: 'Software and AI component inventory from workspace manifests.',
      description: 'Structured component inventory derived from connected workspace manifests. Coverage is limited to observed files.',
      scope: 'SPDX 3.0',
      source: '02_AI_SBOM_SPDX3.json',
      revision: 'Local binder'
    },
    soa: {
      title: 'AI Management Statement',
      kicker: 'ISO/IEC 42001 / SOA',
      subtitle: 'Control applicability and local evidence references.',
      description: 'Draft Statement of Applicability with local artifact references. Does not establish certification or control effectiveness.',
      scope: 'ISO/IEC 42001',
      source: '03_ISO_42001_SOA_AND_READINESS.json',
      revision: 'Local binder'
    },
    annex: {
      title: 'EU AI Act Technical File',
      kicker: 'EU AI ACT / ANNEX IV',
      subtitle: 'Technical documentation with open human applicability review.',
      description: 'Working technical file draft. Does not decide whether Annex IV obligations legally bind this deployment.',
      scope: 'EU AI Act Annex IV',
      source: '04_EU_AI_ACT_ANNEX_IV_DOSSIER.json',
      revision: 'Local binder'
    },
    oscal: {
      title: 'Machine-Readable Controls',
      kicker: 'NIST / OSCAL',
      subtitle: 'Structured control catalog and evidence mappings.',
      description: 'Inspectable machine-readable control references. Mapping presence does not verify operational effectiveness.',
      scope: 'NIST AI RMF / OSCAL',
      source: '05_NIST_OSCAL_CONTINUOUS_ASSESSMENT.json',
      revision: 'Local binder'
    }
  });

  const live = {
    connected: false,
    csrfToken: '',
    rpId: 'localhost',
    workspaceName: 'ISO-42001',
    watchedSources: null,
    workerState: 'unknown', workerAction: '', workerPending: false,
    deliverablesByKey: {},
    activeFix: null,
    stagedFixId: '',
    stagedFixSha: '',
    challenge: null,
    pollTimer: null,
    scanKey: '',
    scanNotice: 'Checking saved scan…',
    auditorRequest: 0,
    mintState: 'idle',
    anchorSeq: 0,
    preferencesSaved: false,
    coreValuesMode: '',
    covenantSigned: false,
    covenantSha256: '',
    covenantSigner: '',
    complianceTier: 'shield'
  };

  const OFFLINE_SPECIMEN = Object.freeze({
    source: 'OFFLINE_SPECIMEN',
    anchor_present: false,
    seq_no: 0,
    merkle_root: '0'.repeat(64),
    pending_stepup_ticket_count: 0,
    workspace_drift: false,
    workspace_digest: null
  });

  const createReleaseSnapshot = () => ({
    identity: {
      environment: 'Production',
      project: 'CompliAhead',
      release: 'v23',
      artifactDigest: 'sha256:6e4b9c2de872f20a9b85e47db8344a60',
      policyDigest: 'sha256:ae91f05ac6d717d75a4ce1ed900862bb',
      policyRevision: 'policy-12'
    },
    revision: 7,
    releaseState: { type: 'ready_for_review', expectedRevision: 7, reviewRequired: true },
    monitoring: 'active',
    scanAgeMinutes: 1,
    repositoryPermission: 'granted',
    eco: false,
    failure: null,
    history: [{ state: 'ready_for_review', revision: 7 }]
  });

  let snapshot = createReleaseSnapshot();
  const ui = {
    popoverOpen: true,
    layout: isTauriStudio ? 'islands' : 'compact',
    activeModal: null,
    modalReturn: null,
    inspectorOpen: false,
    inspectorReturn: null,
    inspectorMode: 'diff',
    inspectorEvidence: 'ropa',
    ceremonyMode: 'release',
    ceremonyBinding: null,
    passkeyVerified: false,
    passkeyMode: 'NONE',
    receiptEnvelope: null,
    receiptFace: 'front',
    onboardPhase: 0,
    savingPreferences: false,
    beliefs: false,
    scene: 'glacier',
    firstRunChecked: false,
    studioTab: 'binder',
    previewMode: 'diff',
    activeCommand: 0,
    toastTimer: null,
    ceremonySeq: 0,
    inspectorSeq: 0,
    ceremonyAnchorPromise: null,
    anchorVerification: null
  };

  async function safeJson(res) {
    try { return await res.json(); } catch (_err) { return {}; }
  }

  async function apiGet(path) {
    const res = await fetch(path, { method: 'GET', cache: 'no-store' });
    const body = await safeJson(res);
    return { status: res.status, body };
  }

  async function apiPost(path, payload) {
    const headers = { 'Content-Type': 'application/json' };
    if (live.csrfToken) {
      headers['X-CompliAhead-CSRF'] = live.csrfToken;
      headers['X-Nomos-CSRF'] = live.csrfToken;
    }
    const res = await fetch(path, { method: 'POST', headers, body: JSON.stringify(payload || {}) });
    const body = await safeJson(res);
    return { status: res.status, body };
  }

  async function fetchLiveAnchor() {
    try {
      const res = await apiGet('/api/os-layer/snapshot');
      if (res.status === 200 && res.body && typeof res.body === 'object') return Object.assign({}, res.body, { source: 'LIVE' });
      return { source: 'LIVE_ERROR', anchor_present: false, status: res.status };
    } catch (_err) {
      return OFFLINE_SPECIMEN;
    }
  }

  function anchorState(a) {
    if (!a) return 'pending';
    if (a.source === 'OFFLINE_SPECIMEN') return 'offline';
    if (a.source === 'LIVE_ERROR') return 'error';
    if (!a.anchor_present) return 'no-anchor';
    return a.workspace_drift ? 'drift' : 'live';
  }

  function renderAnchor(prefix, a) {
    const st = anchorState(a);
    setAttr($('#' + prefix + '-anchor'), 'data-anchor-state', st);
    const seqEl = $('#' + prefix + '-anchor-seq');
    const rootEl = $('#' + prefix + '-anchor-root');
    const tktEl = $('#' + prefix + '-anchor-tickets');
    const driftEl = $('#' + prefix + '-anchor-drift');
    const seqText = st === 'pending' ? 'Reading\u2026'
      : st === 'offline' ? 'Offline specimen #0'
        : st === 'error' ? 'Unavailable (HTTP ' + a.status + ')'
          : st === 'no-anchor' ? 'No WORM anchor' : '#' + a.seq_no;
    if (seqEl) seqEl.textContent = seqText;
    if (rootEl) rootEl.textContent = (a && a.merkle_root) ? String(a.merkle_root).slice(0, 16) + '\u2026' : '--';
    if (tktEl) tktEl.textContent = a ? String(Number(a.pending_stepup_ticket_count) || 0) + ' pending' : '--';
    if (driftEl) driftEl.textContent = !a ? '--' : (st === 'offline' ? 'Not measured' : (a.workspace_drift ? 'Drift detected' : 'Clean'));
  }

  async function refreshPopoverAnchor() {
    const seq = ++live.anchorSeq;
    const a = await fetchLiveAnchor();
    if (seq === live.anchorSeq) renderAnchor('popover', a);
  }

  async function verifyCeremonyAnchor() {
    if (!ui.ceremonyAnchorPromise) return { allowed: false, code: 'LIVE_ANCHOR_UNVERIFIED' };
    const a = await ui.ceremonyAnchorPromise;
    const needsServerAuth = ui.passkeyMode !== 'LOCAL_REHEARSAL_ONLY';
    if (a.source === 'OFFLINE_SPECIMEN') {
      if (needsServerAuth || live.mintState !== 'offline') return { allowed: false, code: 'LIVE_ANCHOR_UNVERIFIED' };
      return { allowed: true, record: { status: 'OFFLINE_SPECIMEN', seqNo: 0, verifiedMerkleRoot: null } };
    }
    if (a.source === 'LIVE_ERROR') return { allowed: false, code: 'LIVE_ANCHOR_UNVERIFIED' };
    if (!a.anchor_present) {
      if (needsServerAuth) return { allowed: false, code: 'LIVE_ANCHOR_UNVERIFIED' };
      if (Number(a.sealed_checkpoint_count) !== 0) return { allowed: false, code: 'ARTIFACT_OR_POLICY_CHANGED' };
      return { allowed: true, record: { status: 'NO_WORM_ANCHOR', seqNo: null, verifiedMerkleRoot: null } };
    }
    try {
      const endpoint = needsServerAuth ? '/api/os-layer/authorize-release' : '/api/os-layer/verify-release-snapshot';
      const bodyPayload = {
        expected_seq_no: a.seq_no,
        expected_merkle_root: a.merkle_root,
        expected_workspace_digest: a.workspace_digest || undefined
      };
      if (needsServerAuth) {
        bodyPayload.challenge_b64url = (live.challenge && live.challenge.challenge_b64url) || '';
      }
      const res = await apiPost(endpoint, bodyPayload);
      if (res.status === 200 && res.body && res.body.allowed === true) {
        return {
          allowed: true,
          record: {
            status: 'LIVE_WORM_VERIFIED',
            seqNo: res.body.seq_no,
            verifiedMerkleRoot: res.body.verified_merkle_root,
            chainTipHash: res.body.chain_tip_hash,
            workspaceDigest: res.body.workspace_digest,
            serverReceiptHmacSha256: res.body.server_receipt_hmac_sha256 || null
          }
        };
      }
      if (res.status === 409) return { allowed: false, code: 'ARTIFACT_OR_POLICY_CHANGED' };
      if (res.status === 403 && res.body && res.body.code) return { allowed: false, code: String(res.body.code) };
      return { allowed: false, code: 'LIVE_ANCHOR_UNVERIFIED' };
    } catch (_err) {
      return { allowed: false, code: 'LIVE_ANCHOR_UNVERIFIED' };
    }
  }

  async function finalizeRelease() {
    if (snapshot.releaseState.type !== 'authorizing') return;
    if (ui.passkeyMode !== 'LOCAL_REHEARSAL_ONLY' && (!live.connected || !live.covenantSigned)) {
      rejectAuthorization(live.connected ? 'COVENANT_SIGNATURE_REQUIRED' : 'LIVE_ANCHOR_UNVERIFIED');
      return;
    }
    const seq = ui.ceremonySeq;
    stopChallengePoll();
    snapshot.failure = null;
    state('authorized');
    state('executing');
    const verdict = await verifyCeremonyAnchor();
    if (seq !== ui.ceremonySeq || ui.activeModal !== 'ceremony-layer' || ui.ceremonyMode !== 'release') {
      if (snapshot.releaseState.type === 'executing' && ensureReady()) state('ready_for_review');
      return;
    }
    if (!verdict.allowed) {
      rejectAuthorization(verdict.code);
      return;
    }
    ui.anchorVerification = verdict.record;
    state('executed');
    state('receipt_issued');
    showReceipt();
  }

  function stopChallengePoll() {
    if (live.pollTimer) {
      clearInterval(live.pollTimer);
      live.pollTimer = null;
    }
  }

  function state(type, details = {}) {
    if (!RELEASE_KINDS.includes(type)) throw new Error('Unknown release state');
    let variant;
    switch (type) {
      case 'evaluating':
        variant = { type, expectedRevision: snapshot.revision, scanPending: true };
        break;
      case 'blocked':
        variant = { type, expectedRevision: snapshot.revision, code: details.code || snapshot.failure || 'REVIEW_BLOCKED' };
        break;
      case 'ready_for_review':
        variant = { type, expectedRevision: snapshot.revision, reviewRequired: true };
        break;
      case 'authorizing':
        variant = { type, expectedRevision: snapshot.revision, challenge: 'STEP_UP_CHALLENGE' };
        break;
      case 'authorized':
        variant = { type, expectedRevision: snapshot.revision, assurance: ui.passkeyMode };
        break;
      case 'executing':
        variant = { type, expectedRevision: snapshot.revision, job: 'loopback-gate' };
        break;
      case 'execution_failed':
        variant = { type, expectedRevision: snapshot.revision, code: details.code || 'EXECUTION_FAILURE' };
        break;
      case 'executed':
        variant = { type, expectedRevision: snapshot.revision, result: 'RECORDED' };
        break;
      case 'receipt_issued':
        variant = {
          type,
          expectedRevision: snapshot.revision,
          receiptId: 'local-gate-' + snapshot.revision,
          rehearsal: ui.passkeyMode === 'LOCAL_REHEARSAL_ONLY',
          assurance: ui.passkeyMode
        };
        break;
    }
    snapshot.releaseState = variant;
    snapshot.history.push({ state: type, revision: snapshot.revision });
    render();
  }

  function guardReason() {
    if (snapshot.repositoryPermission !== 'granted') return 'REPO_PERMISSION_REVOKED';
    if (snapshot.monitoring === 'paused') return 'MONITORING_PAUSED';
    if (snapshot.monitoring === 'stale' || snapshot.scanAgeMinutes > 30) return 'SCAN_STALE';
    return null;
  }

  function ensureReady() {
    const code = guardReason();
    if (code) {
      snapshot.failure = code;
      state('blocked', { code });
      return false;
    }
    return true;
  }

  function showToast(message) {
    const toast = $('#toast');
    if (!toast) return;
    toast.textContent = message;
    toast.classList.add('visible');
    if (ui.toastTimer) clearTimeout(ui.toastTimer);
    ui.toastTimer = setTimeout(() => toast.classList.remove('visible'), 3300);
  }

  function isFocusableVisible(el) {
    if (!el || isHidden(el) || getAttr(el, 'aria-hidden') === 'true') return false;
    if (typeof el.closest === 'function' && el.closest('[aria-hidden="true"],[hidden]')) return false;
    return typeof el.getClientRects !== 'function' || el.getClientRects().length > 0;
  }

  function focusable(container) {
    if (!container) return [];
    return $$('button:not([tabindex="-1"]),input:not([tabindex="-1"]),[href]:not([tabindex="-1"]),[tabindex="0"]', container)
      .filter((el) => !el.disabled && getAttr(el, 'disabled') === null && isFocusableVisible(el));
  }

  function trapTab(event, container) {
    const items = focusable(container);
    if (!items.length) return;
    const first = items[0];
    const last = items[items.length - 1];
    const active = document.activeElement;
    const inside = typeof container.contains === 'function' ? container.contains(active) : true;
    if (event.shiftKey && (active === first || !inside)) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && (active === last || !inside)) {
      event.preventDefault();
      first.focus();
    }
  }

  function monitoringView() {
    const cpuNote = snapshot.eco ? 'Eco (balanced)' : 'Parallel';
    if (!live.connected || live.workerState === 'unknown') {
      return { status: 'unknown', title: 'Worker status unavailable', meta: 'Check the local Studio connection.' };
    }
    if (live.workerState === 'error') {
      return { status: 'blocked', title: 'Background monitoring failed', meta: 'Check monitoring in Organizer. Saved scan results are shown separately.' };
    }
    if (live.workerState === 'external') {
      return { status: 'unknown', title: 'Background service registered', meta: 'Check runtime status for current activity.' };
    }
    if (live.workerState === 'stale') {
      return { status: 'stale', title: 'Background status out of date', meta: 'Refresh to check the worker. Saved scan results are shown separately.' };
    }
    if (live.workerState === 'starting' || live.workerState === 'waiting') {
      return { status: 'unknown', title: live.workerState === 'starting' ? 'Background worker starting' : 'Waiting for a background scan',
        meta: 'CPU setting · ' + cpuNote + ' · Check the saved scan separately.' };
    }
    if (live.workerState === 'idle') {
      return { status: 'paused', title: 'Studio worker inactive', meta: 'CPU setting · ' + cpuNote + ' · Review scan settings in Organizer.' };
    }
    return { status: 'active', title: 'Monitoring active', meta: 'Studio worker running · ' + cpuNote };
  }

  function gateLabel(type) {
    return ({
      evaluating: 'Gate Evaluating',
      blocked: 'Release Gate Blocked',
      ready_for_review: 'Release review required',
      authorizing: 'Awaiting Step-Up',
      authorized: 'Authorized',
      executing: 'Recording Gate',
      execution_failed: 'Execution Failed',
      executed: 'Gate Recorded',
      receipt_issued: 'Receipt Issued'
    })[type];
  }

  function render() {
    const mon = monitoringView();
    const kind = snapshot.releaseState.type;
    setAttr($('#menu-dot'), 'data-status', mon.status);
    setAttr($('#popover-dot'), 'data-status', mon.status);
    setAttr($('#island-dot'), 'data-status', mon.status);
    $('#menu-pill-label').textContent = mon.status === 'active'
      ? (kind === 'ready_for_review' ? '1 Gate' : 'Active')
      : (mon.status === 'unknown' ? 'Unconfirmed' : mon.status === 'blocked' ? 'Blocked' : mon.status === 'stale' ? 'Stale' : 'Paused');
    $('#guardian-kicker').textContent = 'GUARDIAN / ' + mon.status.toUpperCase();
    $('#guardian-title').textContent = mon.title;
    $('#guardian-meta').textContent = mon.meta;
    $('#telemetry-sources').textContent = String(live.watchedSources ?? '--');
    $('#gate-strip-status').textContent = gateLabel(kind);
    $('#gate-strip-meta').textContent = kind === 'blocked'
      ? (snapshot.failure || 'Review blocked')
      : (kind === 'ready_for_review' ? 'Awaiting authorization' : RELEASE_COPY[kind]);
    if (!live.activeFix) {
      $('#staged-fix-heading').textContent = live.connected ? 'No staged fixes' : 'Checking staged fixes';
      $('#staged-fix-target').textContent = '';
    }
    setHidden($('#inspect-diff'), !live.activeFix);
    $('#island-status-label').textContent = 'CompliAhead · ' + mon.title;
    $('#island-status-meta').textContent = mon.meta;
    $('#island-gate-pill').textContent = kind;
    $('#state-explanation').textContent = RELEASE_COPY[kind] + (snapshot.failure ? ' · ' + snapshot.failure : '');
    $('#scope-permission').textContent = 'Local scan only · No remote access inferred';
    const workerButton = $('#scope-worker');
    if (!live.workerPending) $('#scope-worker-status').textContent = mon.title;
    workerButton.disabled = live.workerPending || !live.connected || !live.workerAction;
    workerButton.textContent = live.workerPending ? 'Checking monitoring…' :
      !live.connected ? 'Status unavailable' : live.workerAction === 'start' ? 'Start Studio monitoring' :
      live.workerAction === 'stop' ? 'Stop Studio monitoring' : 'Check monitoring in Organizer';
    $$('[data-adversary="pause"]').forEach(button => {
      button.textContent = snapshot.monitoring === 'paused' ? 'Resume rehearsal' : 'Simulate pause';
    });
    setAttr($('#eco-toggle'), 'aria-pressed', String(snapshot.eco));
    setAttr($('#eco-toggle'), 'title', snapshot.eco ? 'Eco CPU (balanced)' : 'Parallel CPU mode');
    $$('#release-state-controls button').forEach((button) => {
      setAttr(button, 'aria-pressed', String(getAttr(button, 'data-release-state') === kind));
    });
    setHidden($('#control-popover'), ui.layout === 'islands' || !ui.popoverOpen);
    setHidden($('#islands-mode'), ui.layout !== 'islands');
    setAttr($('#menu-pill'), 'aria-expanded', String(ui.layout === 'compact' && ui.popoverOpen));
    setAttr(document.body, 'data-layout', ui.layout);
    renderCeremonyBinding();
  }

  function bindingUnchanged() {
    const bound = ui.ceremonyBinding;
    const identity = snapshot.identity;
    return Boolean(bound) &&
      bound.expectedRevision === snapshot.revision &&
      bound.artifactDigest === identity.artifactDigest &&
      bound.policyDigest === identity.policyDigest &&
      bound.policyRevision === identity.policyRevision;
  }

  function renderCeremonyBinding() {
    const b = ui.ceremonyBinding;
    const identity = snapshot.identity;
    $('#ceremony-revision').textContent = String(b ? b.expectedRevision : snapshot.revision);
    $('#ceremony-artifact').textContent = (b ? b.artifactDigest : identity.artifactDigest).slice(0, 26) + '…';
    $('#ceremony-policy').textContent = (b ? b.policyDigest : identity.policyDigest).slice(0, 26) + '…';
    $('#ceremony-policy-revision').textContent = b ? b.policyRevision : identity.policyRevision;
  }

  function restoreFocus(element) {
    const ok = element && element.isConnected !== false && isFocusableVisible(element);
    const target = ok ? element : $('#menu-pill');
    if (target) target.focus();
  }

  function mapDeliverables(items, excluded) {
    const map = {};
    for (const [key, spec] of Object.entries(EVIDENCE_DEFAULTS)) {
      const matches = items.filter(item => item?.filename === spec.source);
      const omitted = excluded.includes(spec.source);
      const item = !omitted && matches.length === 1 ? matches[0] : null;
      if (item) map[key] = item;
      const text = item
        ? (item.standard || spec.scope) + ' · ' + item.bytes + ' B' + (item.sha256 ? ' · ' + item.sha256.slice(0, 8) + '…' : '')
        : (omitted ? 'Outside selected markets' : 'Unavailable');
      $$('[data-evidence-meta="' + key + '"]').forEach(el => { el.textContent = text; });
      $$('[data-evidence="' + key + '"], [data-command="' + key + '"]').forEach(el => { el.disabled = !item; });
    }
    live.deliverablesByKey = map;
  }

  function scanLabel(org) {
    const when = org.last_organized_iso || org.last_scan_iso || 'Time unavailable';
    switch (org.status) {
      case 'PARTIAL': return 'Selected folders · Partial scan · ' + when;
      case 'SCAN_COMPLETE': return 'Whole project · Last saved scan · ' + when;
      case 'SCAN_ERROR': return 'Scan or verification failed. Scan again in Organizer.';
      case 'FOLDER_UNAVAILABLE': return 'Folder unavailable. Restore it or update Setup, then scan again.';
      case 'NO_FOLDERS': return 'Choose folders in Setup.';
      case 'WAITING_FOR_SCAN': return 'Run the first scan in Organizer.';
      default: return 'Scan status unavailable. Sync to retry.';
    }
  }

  function resetAuditor(message) {
    live.auditorRequest += 1;
    clearNode($('#auditor-table-body'));
    $('#auditor-summary-copy').textContent = message;
    $('#auditor-conformity-label').textContent = 'Conformity: NOT CLAIMED';
    return live.auditorRequest;
  }

  function clearPreviews() {
    ui.inspectorSeq += 1;
    closeInspector(false);
    live.stagedFixId = '';
    live.stagedFixSha = '';
    setHidden($('#apply-staged-fix'), true);
    for (const id of ['document-text-well', 'island-artifact-well']) {
      $('#' + id).textContent = '';
      setHidden($('#' + id), true);
    }
    for (const id of ['document-merkle', 'document-source', 'document-revision', 'document-title',
      'inspector-diff-file', 'inspector-diff-sha', 'inspector-diff-target', 'apply-fix-status',
      'island-artifact-kicker', 'island-artifact-description', 'island-diff-file']) {
      $('#' + id).textContent = '';
    }
    $('#island-artifact-title').textContent = live.scanKey ? 'Select a report' : 'No report available';
    clearNode($('#inspector-diff-lines'));
    clearNode($('#island-diff-lines'));
  }

  function updateBinder(org, items, limit) {
    const excluded = Array.isArray(org.excluded_deliverables) ? org.excluded_deliverables : [];
    mapDeliverables(items, excluded);
    const available = items.length > 0 && Object.keys(live.deliverablesByKey).length === items.length;
    // Include file digests and scope, since scans can share a timestamp.
    const key = available ? JSON.stringify(org) : '';
    const changed = key !== live.scanKey;
    live.scanKey = key;
    live.scanNotice = !available && ['PARTIAL', 'SCAN_COMPLETE'].includes(org.status)
      ? 'Binder incomplete. Scan again in Organizer.' : scanLabel(org);
    if (available && Number.isSafeInteger(limit) && limit > 0 && live.watchedSources > limit) {
      live.scanNotice += ' · Background checks track the first ' + limit.toLocaleString() +
        ' files plus policy documents. Scan again in Organizer for the full selection.';
    }
    $('#scope-scan').textContent = live.scanNotice;
    $('#binder-scan-status').textContent = live.scanNotice + (live.workerState === 'error' ? ' · Background monitoring failed.' : '');
    $('#export-zip').disabled = !available;
    $('#auditor-reverify').disabled = !available;
    if (changed || !available) {
      clearPreviews();
      resetAuditor(available ? 'Verify the latest saved binder.' : live.scanNotice);
    }
    return changed;
  }

  let workspaceStatusRequest = 0;

  async function syncLiveWorkspace() {
    const request = ++workspaceStatusRequest;
    try {
      const [metaRes, statusRes] = await Promise.all([
        apiGet('/api/bootstrap-meta'),
        apiGet('/api/autopilot/status')
      ]);
      if (request !== workspaceStatusRequest) return;
      if (metaRes.status === 200 && metaRes.body) {
        live.csrfToken = metaRes.body.csrf_token || live.csrfToken;
        live.rpId = metaRes.body.rp_id || live.rpId;
      }
      if (statusRes.status !== 200 || !statusRes.body?.organizer) throw new Error('Status unavailable');
      {
        const st = statusRes.body;
        const org = st.organizer || {};
        const saved = org.status === 'SCAN_COMPLETE' || org.status === 'PARTIAL';
        const deliverables = saved && Array.isArray(org.binder_deliverables) ? org.binder_deliverables : [];
        const fixes = org.status === 'SCAN_COMPLETE' && Array.isArray(org.staged_fixes) ? org.staged_fixes : [];
        const unapplied = fixes.filter((f) => !f.applied);
        live.connected = true;
        const seen = org.scan_evidence?.files_seen;
        live.watchedSources = saved && Number.isSafeInteger(seen) && seen >= 0 ? seen : null;
        const wsRoot = (st.host && st.host.workspace_root) ? String(st.host.workspace_root) : 'Local Workspace';
        const parts = wsRoot.split('/').filter(Boolean);
        live.workspaceName = parts[parts.length - 1] || wsRoot;
        $('#menu-workspace-label').textContent = live.workspaceName;
        $('#scope-workspace').textContent = wsRoot;
        const rptTitle = $('#receipt-project-title');
        if (rptTitle) rptTitle.textContent = live.workspaceName;
        const gateMeta = $('#gate-strip-meta');
        if (gateMeta) gateMeta.textContent = live.workspaceName + ' · Production';
        const svc = st.service || {};
        const clouds = Array.isArray(svc.cloud_scopes) && svc.cloud_scopes.length ? svc.cloud_scopes.join(', ') : 'None selected';
        $('#scope-repos').textContent = clouds;
        const worker = st.worker || {};
        live.workerState = worker.last_error || worker.activity === 'error' ? 'error' :
          worker.worker_running === true ? (['running', 'starting', 'waiting', 'stale'].includes(worker.activity) ? worker.activity : 'unknown') :
          svc.os_registration_confirmed === true ? 'external' : worker.worker_running === false ? 'idle' : 'unknown';
        const folders = svc.selected_folders || (svc.onboarding_profile || {}).selected_folders;
        $('#scope-watch').textContent = svc.watch_scope === 'all_files' ? 'All project files' :
          (Array.isArray(folders) && folders.length ? 'Selected project folders' : 'No project files selected');
        snapshot.eco = svc.cpu_mode === 'balanced';
        const managed = svc.os_registration_confirmed || ['MACOS_LAUNCHAGENT_WRITTEN', 'MACOS_LAUNCHAGENT_LOADED'].includes(svc.os_registration_mode);
        const scoped = svc.watch_scope === 'all_files' || (svc.watch_scope === 'workspace_only' && Array.isArray(folders) && folders.length);
        live.workerAction = managed ? '' : svc.installed === true && worker.worker_running === true ? 'stop' :
          svc.installed === false && live.workerState === 'idle' && scoped ? 'start' : '';
        const onb = st.onboarding_state || {};
        if (!(ui.activeModal === 'ceremony-layer' && ui.ceremonyMode === 'onboarding')) {
          if (typeof onb.beliefs_enabled === 'boolean') ui.beliefs = onb.beliefs_enabled;
          if (typeof onb.core_values_mode === 'string') live.coreValuesMode = onb.core_values_mode;
        }
        if (typeof onb.scene === 'string' && ['glacier', 'midnight', 'graphite'].includes(onb.scene)) {
          applyScene(onb.scene, false);
        }
        live.preferencesSaved = onb.quick_setup_completed === true || onb.v5_setup_completed === true;
        const prof = svc.onboarding_profile || {};
        const cmState = window.CompliAheadComplianceMode && typeof window.CompliAheadComplianceMode.getState === 'function'
          ? window.CompliAheadComplianceMode.getState()
          : null;
        if (cmState && typeof cmState.compliance_mode === 'string' && cmState.compliance_mode) {
          live.complianceTier = cmState.compliance_mode;
        } else if (typeof prof.compliance_tier === 'string' && prof.compliance_tier) {
          live.complianceTier = prof.compliance_tier;
        }
        const cov = st.covenant || {};
        live.covenantSigned = Boolean(cov.signed);
        live.covenantSha256 = String(cov.covenant_payload_sha256 || '');
        live.covenantSigner = String(cov.accountable_human_name || '');
        renderCovenantGate();
        if (!ui.firstRunChecked) {
          ui.firstRunChecked = true;
          const isRootEntry = (window.location.pathname || '/') === '/' && !queryParams.get('view') && !queryParams.get('tab');
          const complianceModalOpen = !isHidden($('#compliance-launch-modal'));
          const complianceHandled = Boolean(window.CompliAheadComplianceMode);
          if (isRootEntry && !live.preferencesSaved && !svc.installed && !live.covenantSigned && !ui.activeModal && !ui.inspectorOpen && !complianceModalOpen && !complianceHandled) {
            openCeremony('onboarding', $('#open-setup'));
          }
        }
        $('#telemetry-artifacts').textContent = String(deliverables.length).padStart(2, '0');
        $('#telemetry-advisories').textContent = String(unapplied.length).padStart(2, '0');
        const changed = updateBinder(org, deliverables, worker.metadata_limit);
        live.activeFix = live.scanKey ? unapplied[0] || fixes[0] || null : null;
        $('#island-inspect-diff').disabled = !live.activeFix;
        if (changed && ui.layout === 'islands' && ui.previewMode === 'diff') loadStagedFixPreview();
        if (live.activeFix) {
          $('#staged-fix-heading').textContent = unapplied.length
            ? unapplied.length + ' staged fix' + (unapplied.length === 1 ? '' : 'es') + ' ready'
            : 'All staged fixes promoted';
          $('#staged-fix-target').textContent = live.activeFix.target_path || live.activeFix.title || live.activeFix.fix_id;
        }
        const badge = $('#live-telemetry-badge');
        setAttr(badge, 'data-live', 'true');
        badge.textContent = 'Loopback live · ' + (live.scanKey ? deliverables.length + ' reports' : live.scanNotice);
        if (!(ui.activeModal === 'ceremony-layer' && ui.ceremonyMode === 'release')) {
          if (svc.watch_scope === 'all_files' && org.status === 'SCAN_COMPLETE' &&
              org.total_count > 0 && typeof org.completion_percent === 'number') {
            snapshot.identity.policyRevision = 'readiness-' + org.completion_percent + 'pct';
          } else {
            snapshot.identity.policyRevision = 'No readiness results';
          }
        }
      }
      render();
      return true;
    } catch (_err) {
      if (request !== workspaceStatusRequest) return;
      const badge = $('#live-telemetry-badge');
      setAttr(badge, 'data-live', 'false');
      live.connected = false;
      live.workerState = 'unknown';
      live.watchedSources = null;
      live.activeFix = null;
      $('#island-inspect-diff').disabled = true;
      updateBinder({}, []);
      for (const id of ['telemetry-artifacts', 'telemetry-advisories', 'scope-repos', 'scope-watch']) {
        $('#' + id).textContent = '--';
      }
      badge.textContent = 'Local status unavailable';
      render();
      return false;
    }
  }

  function renderDiffLines(container, unifiedDiff) {
    clearNode(container);
    const lines = String(unifiedDiff || '').split('\n').filter((line) => line.length > 0).slice(0, 42);
    if (!lines.length) {
      const row = document.createElement('div');
      row.className = 'diff-line';
      const gutter = document.createElement('span');
      gutter.textContent = '·';
      const code = document.createElement('span');
      code.textContent = 'No unified diff lines returned.';
      row.appendChild(gutter);
      row.appendChild(code);
      container.appendChild(row);
      return;
    }
    lines.forEach((rawLine) => {
      const row = document.createElement('div');
      let cls = 'diff-line';
      let marker = ' ';
      let body = rawLine;
      if (rawLine.startsWith('+') && !rawLine.startsWith('+++')) {
        cls = 'diff-line added';
        marker = '+';
        body = rawLine.slice(1);
      } else if (rawLine.startsWith('-') && !rawLine.startsWith('---')) {
        cls = 'diff-line removed';
        marker = '−';
        body = rawLine.slice(1);
      } else if (rawLine.startsWith('@@')) {
        marker = '@';
      }
      row.className = cls;
      const s1 = document.createElement('span');
      s1.textContent = marker;
      const s2 = document.createElement('span');
      s2.textContent = body;
      row.appendChild(s1);
      row.appendChild(s2);
      container.appendChild(row);
    });
  }

  async function loadStagedFixPreview() {
    if (!live.activeFix || !live.activeFix.fix_id) return;
    live.stagedFixId = live.stagedFixSha = '';
    setHidden($('#apply-staged-fix'), true);
    clearNode($('#inspector-diff-lines'));
    clearNode($('#island-diff-lines'));
    for (const id of ['inspector-diff-standard', 'inspector-diff-sha', 'inspector-diff-file',
      'inspector-diff-target', 'island-diff-file']) $('#' + id).textContent = '';
    $('#apply-fix-status').textContent = 'Loading preview…';
    const reqSeq = ++ui.inspectorSeq;
    try {
      const res = await apiGet('/api/autopilot/fix-preview?id=' + encodeURIComponent(live.activeFix.fix_id));
      if (reqSeq !== ui.inspectorSeq) return;
      const p = res.body;
      if (res.status !== 200 || p?.fix_id !== live.activeFix.fix_id || p.filename !== live.activeFix.filename ||
          !/^[a-f0-9]{64}$/.test(p.staged_sha256) || p.staged_sha256.slice(0, 16) !== live.activeFix.sha256) {
        throw new Error('Preview unavailable');
      }
      live.stagedFixId = p.fix_id || live.activeFix.fix_id;
      live.stagedFixSha = p.staged_sha256 || '';
      $('#inspector-title').textContent = p.title || 'Review suggested change';
      $('#inspector-diff-standard').textContent = p.standard || 'Scoped Autofix';
      $('#inspector-diff-sha').textContent = 'Staged SHA-256: ' + (live.stagedFixSha ? live.stagedFixSha.slice(0, 16) + '…' : 'n/a');
      $('#inspector-diff-file').textContent = p.fix_id || 'staged_fix';
      $('#inspector-diff-target').textContent = p.writes_to || 'applied_fixes/';
      $('#island-diff-file').textContent = p.fix_id || 'staged_fix';
      renderDiffLines($('#inspector-diff-lines'), p.unified_diff);
      renderDiffLines($('#island-diff-lines'), p.unified_diff);
      if (p.already_applied) {
        $('#apply-fix-status').textContent = 'Already promoted to ' + (p.writes_to || 'applied_fixes/');
        setHidden($('#apply-staged-fix'), true);
      } else {
        $('#apply-fix-status').textContent = 'Ready to promote under SHA-256 compare-and-swap (' + live.stagedFixSha.slice(0, 12) + '…).';
        setHidden($('#apply-staged-fix'), false);
      }
    } catch (_err) {
      if (reqSeq !== ui.inspectorSeq) return;
      const message = 'Preview unavailable or changed. Refresh Studio and review the latest scan.';
      $('#apply-fix-status').textContent = message;
      $('#island-diff-file').textContent = message;
    }
  }

  async function promoteStagedFix() {
    if (!live.stagedFixId || !live.stagedFixSha) return;
    try {
      const res = await apiPost('/api/autopilot/apply-fix', {
        id: live.stagedFixId,
        expected_sha256: live.stagedFixSha
      });
      if (res.status === 200 && res.body) {
        const dest = res.body.writes_to || 'applied_fixes/';
        const sha = (res.body.applied_sha256 || live.stagedFixSha).slice(0, 12);
        $('#apply-fix-status').textContent = 'Applied to ' + dest + ' · SHA ' + sha + '…';
        setHidden($('#apply-staged-fix'), true);
        showToast('Promoted staged fix to ' + dest);
        await syncLiveWorkspace();
      } else if (res.status === 409) {
        $('#apply-fix-status').textContent = 'Compare-and-swap conflict (409): staged digest changed.';
        showToast('409 Conflict: re-inspect staged diff.');
      } else {
        $('#apply-fix-status').textContent = 'Promotion refused (' + res.status + ').';
      }
    } catch (_err) {
      $('#apply-fix-status').textContent = 'Network error promoting staged fix.';
    }
  }

  async function loadDeliverableDetail(key) {
    const fallback = EVIDENCE_DEFAULTS[key] || EVIDENCE_DEFAULTS.ropa;
    const mapped = live.deliverablesByKey[key];
    if (!mapped) return;
    const filename = mapped.filename;
    for (const id of ['document-text-well', 'island-artifact-well']) {
      $('#' + id).textContent = '';
      setHidden($('#' + id), true);
    }
    $('#document-merkle').textContent = 'Checking report…';
    $('#island-artifact-kicker').textContent = 'Checking report…';
    const reqSeq = ++ui.inspectorSeq;
    try {
      const res = await apiGet('/api/autopilot/deliverable?id=' + encodeURIComponent(filename));
      if (reqSeq !== ui.inspectorSeq) return;
      const doc = res.body;
      if (res.status !== 200 || doc?.id !== filename || !mapped.sha256 ||
          doc.sha256_recorded !== mapped.sha256 || doc.sha256_computed !== mapped.sha256 ||
          doc.digest_matches_manifest !== true) {
        throw new Error('Report unavailable');
      }
      const merkle = doc.merkle || {};
      const shaShort = (doc.sha256_computed || '').slice(0, 16);
      $('#document-title').textContent = doc.title || fallback.title;
      $('#inspector-title').textContent = doc.title || fallback.title;
      $('#document-scope').textContent = doc.standard || fallback.scope;
      $('#document-source').textContent = doc.id || filename;
      $('#document-revision').textContent = 'sha256:' + shaShort + '… · manifest_match=' + Boolean(doc.digest_matches_manifest);
      $('#document-merkle').textContent = (merkle.algorithm || 'RFC6962_SHA256') +
        ' · leaf ' + (merkle.leaf_index ?? 0) + '/' + (merkle.leaf_count ?? 1) +
        ' · proof_verifies=' + Boolean(merkle.proof_verifies);
      const excerpt = String(doc.text || '').slice(0, 2400);
      const docWell = $('#document-text-well');
      docWell.textContent = excerpt;
      setHidden(docWell, !excerpt);
      $('#island-artifact-kicker').textContent = (doc.standard || fallback.kicker) + ' · MERKLE VERIFIED=' + Boolean(merkle.proof_verifies);
      $('#island-artifact-title').textContent = doc.title || fallback.title;
      $('#island-artifact-description').textContent = 'sha256:' + shaShort + '… · inclusion proof verifies: ' + Boolean(merkle.proof_verifies);
      const islandWell = $('#island-artifact-well');
      islandWell.textContent = excerpt;
      setHidden(islandWell, !excerpt);
    } catch (_err) {
      if (reqSeq !== ui.inspectorSeq) return;
      const message = 'Report unavailable or changed. Sync the binder and try again.';
      $('#document-merkle').textContent = message;
      $('#document-revision').textContent = '';
      $('#island-artifact-title').textContent = fallback.title;
      $('#island-artifact-kicker').textContent = message;
      $('#island-artifact-description').textContent = '';
    }
  }

  function closeInspector(restore = true) {
    if (!ui.inspectorOpen) return;
    ui.inspectorSeq += 1;
    ui.inspectorOpen = false;
    setHidden($('#evidence-inspector'), true);
    if (restore) restoreFocus(ui.inspectorReturn);
  }

  function openInspector(mode, id = 'ropa', source = document.activeElement) {
    closeModal(false);
    if (mode === 'diff' ? !live.activeFix : !live.deliverablesByKey[id]) {
      showToast('Unavailable in the saved scan.');
      return;
    }
    ui.inspectorReturn = source;
    ui.inspectorMode = mode;
    ui.inspectorEvidence = id;
    ui.inspectorOpen = true;
    const doc = EVIDENCE_DEFAULTS[id] || EVIDENCE_DEFAULTS.ropa;
    setHidden($('#inspector-diff'), mode !== 'diff');
    setHidden($('#inspector-document'), mode === 'diff');
    $('#inspector-kicker').textContent = mode === 'diff' ? 'BOUNDED SUGGESTION' : doc.kicker;
    $('#inspector-title').textContent = mode === 'diff' ? 'Review suggested change' : doc.title;
    $('#inspector-subtitle').textContent = mode === 'diff'
      ? 'A proposal for your decision; project source files are never modified automatically.'
      : doc.subtitle;
    $('#inspector-review-label').textContent = mode === 'diff' ? 'Review boundary' : 'Inspect scope';
    $('#document-title').textContent = doc.title;
    $('#document-description').textContent = doc.description;
    $('#document-scope').textContent = doc.scope;
    $('#document-source').textContent = doc.source;
    $('#document-revision').textContent = doc.revision;
    $('#inspector-footnote').textContent = 'Artifact availability and local hashes do not establish legal conformity or certification.';
    setHidden($('#evidence-inspector'), false);
    $('#close-inspector').focus();
    if (mode === 'diff') {
      loadStagedFixPreview();
    } else {
      loadDeliverableDetail(id);
    }
  }

  function closeModal(restore = true) {
    if (!ui.activeModal) return;
    ui.ceremonySeq += 1;
    ui.ceremonyAnchorPromise = null;
    stopChallengePoll();
    const old = ui.activeModal;
    const returnTo = ui.modalReturn;
    setHidden($('#' + old), true);
    ui.activeModal = null;
    ui.modalReturn = null;
    setAttr(document.body, 'data-sheet-open', 'false');
    if (old === 'ceremony-layer' && ui.ceremonyMode === 'release' && snapshot.releaseState.type === 'authorizing') {
      if (ensureReady()) state('ready_for_review');
    }
    if (restore) restoreFocus(returnTo);
  }

  function openModal(id, source = document.activeElement) {
    if (ui.activeModal) closeModal(false);
    if (ui.inspectorOpen) closeInspector(false);
    ui.activeModal = id;
    ui.modalReturn = source;
    setAttr(document.body, 'data-sheet-open', 'true');
    setHidden($('#' + id), false);
    if (id === 'spotlight-layer') {
      $('#command-input').value = '';
      updateCommandList();
      $('#command-input').focus();
    } else if (id === 'utility-layer') {
      $('#close-utility').focus();
    } else {
      $('#close-ceremony').focus();
    }
  }

  function setLayout(layout) {
    if (layout !== 'compact' && layout !== 'islands') return;
    closeModal(false);
    closeInspector(false);
    ui.layout = layout;
    ui.popoverOpen = true;
    render();
    if (layout === 'islands') {
      loadStagedFixPreview();
    }
    restoreFocus(layout === 'islands' ? $('#collapse-islands') : $('#menu-pill'));
    showToast(layout === 'islands' ? 'Floating Islands expanded.' : 'Returned to quiet menu-bar layer.');
  }

  function togglePopover() {
    if (ui.layout === 'islands') {
      setLayout('compact');
      return;
    }
    if (ui.activeModal) closeModal(false);
    if (ui.inspectorOpen) closeInspector(false);
    ui.popoverOpen = !ui.popoverOpen;
    render();
    if (ui.popoverOpen) {
      $('#control-popover').focus();
      refreshPopoverAnchor();
      syncLiveWorkspace();
    }
    else $('#menu-pill').focus();
  }

  function showUtility(mode, source = document.activeElement) {
    setHidden($('#materials-content'), mode !== 'materials');
    setHidden($('#scope-content'), mode !== 'scope');
    $('#utility-kicker').textContent = mode === 'scope' ? 'OBSERVATION BOUNDARY' : 'DISPLAY MATERIALS';
    setAttr($('.utility-sheet'), 'aria-labelledby', mode === 'scope' ? 'scope-title' : 'utility-title');
    $('#utility-title').textContent = mode === 'scope' ? 'Monitoring scope' : 'Connected to your space';
    openModal('utility-layer', source);
  }

  function renderQrSvgSafely(svgMarkup) {
    const slot = $('#watch-qr-slot');
    if (!slot) return;
    clearNode(slot);
    const docSvg = document.querySelector('svg');
    const SVG_NS = (docSvg && docSvg.namespaceURI) || ('http:' + '//www.w3.org/2000/svg');
    if (!svgMarkup || typeof DOMParser !== 'function' || typeof document.createElementNS !== 'function') {
      setHidden(slot, true);
      return;
    }
    try {
      const parsed = new DOMParser().parseFromString(String(svgMarkup), 'image/svg+xml');
      if (!parsed || parsed.querySelector('parsererror')) {
        setHidden(slot, true);
        return;
      }
      const rootSvg = parsed.documentElement;
      if (!rootSvg || String(rootSvg.nodeName).toLowerCase() !== 'svg') {
        setHidden(slot, true);
        return;
      }
      const allowedTags = new Set(['svg', 'rect', 'path', 'g']);
      const allowedAttrs = new Set(['viewBox', 'width', 'height', 'x', 'y', 'd', 'fill', 'role', 'aria-label']);
      const safeFill = /^(#[0-9a-fA-F]{3,8}|none|currentColor|black|white)$/i;
      const safeNum = /^\s*-?\d+(?:\.\d+)?\s*$/;
      const safeViewBox = /^\s*-?\d+(?:\.\d+)?(?:[\s,]+-?\d+(?:\.\d+)?){3}\s*$/;
      const safePathD = /^[MmLlHhVvCcSsQqTtAaZz0-9.,\s+-]+$/;
      let nodeCount = 0;
      const cloneClean = (src, depth) => {
        if (depth > 16 || nodeCount >= 2500) return null;
        const tag = String(src.nodeName || '').toLowerCase();
        if (!allowedTags.has(tag)) return null;
        if (tag === 'svg' && depth > 0) return null;
        nodeCount += 1;
        const copy = document.createElementNS(SVG_NS, tag);
        Array.from(src.attributes || []).forEach((attr) => {
          if (!allowedAttrs.has(attr.name)) return;
          const val = String(attr.value || '').trim();
          if (attr.name === 'fill' && !safeFill.test(val)) return;
          if ((attr.name === 'x' || attr.name === 'y' || attr.name === 'width' || attr.name === 'height') && !safeNum.test(val)) return;
          if (attr.name === 'viewBox' && !safeViewBox.test(val)) return;
          if (attr.name === 'd' && !safePathD.test(val)) return;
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
      const safeSvg = cloneClean(rootSvg, 0);
      if (safeSvg) {
        slot.appendChild(safeSvg);
        setHidden(slot, false);
      } else {
        setHidden(slot, true);
      }
    } catch (_err) {
      setHidden(slot, true);
    }
  }

  function setCandidateButtons(candidates) {
    const arr = Array.isArray(candidates) && candidates.length === 3 ? candidates : [42, 51, 18];
    $$('#watch-card [data-number]').forEach((button, index) => {
      const val = String(arr[index]);
      setAttr(button, 'data-number', val);
      button.textContent = val;
    });
  }

  function startChallengeStatusPoll(challengeId) {
    stopChallengePoll();
    if (!challengeId) return;
    live.pollTimer = setInterval(async () => {
      if (ui.activeModal !== 'ceremony-layer' || ui.ceremonyMode !== 'release' || !isHidden($('#receipt-view'))) {
        stopChallengePoll();
        return;
      }
      try {
        const res = await apiGet('/api/challenge-status?challenge_id=' + encodeURIComponent(challengeId));
        if (res.status !== 200 || !res.body) return;
        const st = res.body.status;
        const tier = String(res.body.liveness_tier || '').toUpperCase();
        if (st === 'VERIFIED') {
          stopChallengePoll();
          if (snapshot.releaseState.type !== 'authorizing') return;
          if (tier.includes('CAMERALESS')) {
            rejectAuthorization('REPORT_ONLY_CAMERALESS');
            return;
          }
          if (!live.connected || !live.covenantSigned) {
            rejectAuthorization(live.connected ? 'COVENANT_SIGNATURE_REQUIRED' : 'LIVE_ANCHOR_UNVERIFIED');
            return;
          }
          if (!bindingUnchanged()) {
            rejectAuthorization('ARTIFACT_OR_POLICY_CHANGED');
            return;
          }
          if (!ensureReady()) {
            rejectAuthorization(snapshot.failure || 'REVIEW_BLOCKED');
            return;
          }
          ui.passkeyVerified = true;
          ui.passkeyMode = 'COMPANION_QUORUM_VERIFIED';
          finalizeRelease();
        } else if (st === 'REFUSED') {
          stopChallengePoll();
          rejectAuthorization('COMPANION_REFUSED');
        }
      } catch (_err) {
        // Keep polling quietly while modal remains open.
      }
    }, 1500);
  }

  // A pairing link is only ever shown for the challenge minted in this ceremony.
  function clearPairingLink() {
    const link = $('#watch-pwa-link');
    if (!link) return;
    link.removeAttribute('href');
    setHidden(link, true);
  }

  async function mintLiveReleaseChallenge(expectedSeq) {
    $('#ceremony-ticket').textContent = 'Minting…';
    $('#confirmation-label').textContent = 'Confirm code: -- · Choose on paired device';
    try {
      const snap = ui.ceremonyAnchorPromise ? await ui.ceremonyAnchorPromise : null;
      const cand = String((snap && (snap.workspace_digest || snap.merkle_root)) || '').trim().toLowerCase();
      const diffQs = /^[0-9a-f]{64}$/.test(cand) ? '&diff_sha256=' + cand : '';
      const res = await apiGet('/api/challenge?semantic_target=PUBLISH_RELEASE' + diffQs);
      if (expectedSeq !== ui.ceremonySeq || ui.activeModal !== 'ceremony-layer' || ui.ceremonyMode !== 'release') return;
      if (res.status !== 200 || !res.body || !res.body.challenge) {
        clearPairingLink();
        live.mintState = 'refused';
        return;
      }
      live.mintState = 'live';
      if (res.body.csrf_token) live.csrfToken = res.body.csrf_token;
      const ch = res.body.challenge;
      live.challenge = ch;
      $('#ceremony-ticket').textContent = ch.ticket_id || (ch.challenge_b64url || '').slice(0, 14) || 'LIVE_CHALLENGE';
      $('#confirmation-label').textContent = 'Confirm code: ' + ch.confirm_code + ' · Choose on paired device';
      setCandidateButtons(ch.confirm_candidates);
      renderQrSvgSafely(res.body.pairing_qr_svg);
      const joinLink = $('#watch-pwa-link');
      const rawUrl = String((res.body && res.body.pairing_url) || '');
      if (joinLink && isSafeCompanionPairingUrl(rawUrl)) {
        setAttr(joinLink, 'href', rawUrl);
        joinLink.href = rawUrl;
        setHidden(joinLink, false);
      } else {
        clearPairingLink(); // no earlier accepted target survives a refused pairing URL
      }
      $('#watch-hint').textContent = 'Waiting for companion or match ' + ch.confirm_code;
      if (ui.passkeyMode !== 'LOCAL_REHEARSAL_ONLY') startChallengeStatusPoll(ch.challenge_b64url);
    } catch (_err) {
      if (expectedSeq !== ui.ceremonySeq) return;
      renderQrSvgSafely('');
      clearPairingLink();
      live.mintState = 'offline';
      $('#ceremony-ticket').textContent = 'LOCAL_REHEARSAL';
      $('#confirmation-label').textContent = 'Confirm code: 42 · Offline rehearsal';
      setCandidateButtons([42, 51, 18]);
    }
  }

  function openCeremony(mode, source = document.activeElement) {
    stopChallengePoll();
    clearPairingLink();
    ui.ceremonyMode = mode;
    setAttr($('#ceremony-cluster'), 'data-ceremony', mode);
    setAttr($('#ceremony-sheet'), 'aria-labelledby', mode === 'release' ? 'ceremony-title' : 'onboard-title');
    setHidden($('#release-view'), mode !== 'release');
    setHidden($('#receipt-view'), true);
    setHidden($('#onboard-view'), mode !== 'onboarding');
    setHidden($('#watch-card'), mode === 'onboarding');
    setHidden($('#passkey-tty-box'), true);
    openModal('ceremony-layer', source);
    const seq = ++ui.ceremonySeq;
    if (mode === 'release') {
      ui.passkeyVerified = false;
      ui.passkeyMode = 'NONE';
      ui.receiptFace = 'front';
      live.challenge = null;
      live.mintState = 'pending';
      ui.ceremonyBinding = {
        expectedRevision: snapshot.revision,
        artifactDigest: snapshot.identity.artifactDigest,
        policyDigest: snapshot.identity.policyDigest,
        policyRevision: snapshot.identity.policyRevision
      };
      $('#simulate-passkey').disabled = false;
      $('#verify-hardware-passkey').disabled = false;
      $('#ceremony-message').className = 'ceremony-message';
      $('#ceremony-message').textContent = 'Verify hardware passkey (or run rehearsal check), then confirm the matching code on your paired device.';
      renderCovenantGate();
      setCandidateButtons([42, 51, 18]);
      if (snapshot.releaseState.type === 'receipt_issued' && snapshot.releaseState.rehearsal && ensureReady()) {
        state('ready_for_review');
      }
      if (snapshot.releaseState.type === 'receipt_issued' && !snapshot.releaseState.rehearsal) {
        ui.passkeyMode = snapshot.releaseState.assurance || ui.passkeyMode;
        showReceipt();
      } else if (snapshot.releaseState.type === 'ready_for_review' && ensureReady()) {
        ui.anchorVerification = null;
        renderAnchor('ceremony', null);
        ui.ceremonyAnchorPromise = fetchLiveAnchor().then((a) => {
          if (seq === ui.ceremonySeq) renderAnchor('ceremony', a);
          return a;
        });
        state('authorizing');
        mintLiveReleaseChallenge(seq);
      } else {
        $('#simulate-passkey').disabled = true;
        $('#verify-hardware-passkey').disabled = true;
        $('#ceremony-message').className = 'ceremony-message error';
        $('#ceremony-message').textContent = 'Gate not ready: ' + gateLabel(snapshot.releaseState.type) + '. Restore conditions or reset scenario.';
      }
    } else {
      ui.onboardPhase = 0;
      $('#onboard-save-error').textContent = '';
      renderOnboarding();
    }
  }

  function rejectAuthorization(code) {
    stopChallengePoll();
    snapshot.failure = code;
    state('blocked', { code });
    const msg = code === 'CONFIRM_CODE_MISMATCH'
      ? 'CONFIRM_CODE_MISMATCH: Paired number did not match. No release authorization or receipt occurred.'
      : code === 'COMPANION_REFUSED'
        ? 'COMPANION_REFUSED: Companion verification refused this challenge.'
        : code === 'REPORT_ONLY_CAMERALESS'
          ? 'REPORT_ONLY_CAMERALESS: Camera-less companion paths record advisory reports only and cannot authorize release.'
          : code === 'COVENANT_SIGNATURE_REQUIRED'
            ? 'COVENANT_SIGNATURE_REQUIRED: Sign the 95/5 Founder Covenant before hardware release authorization.'
            : code === 'LIVE_ANCHOR_UNVERIFIED'
              ? 'LIVE_ANCHOR_UNVERIFIED: The live WORM anchor could not be re-verified. No release receipt was issued.'
              : 'ARTIFACT_OR_POLICY_CHANGED: Artifact or policy changed mid-review. Open a fresh challenge.';
    $('#ceremony-message').textContent = msg;
    $('#ceremony-message').className = 'ceremony-message error';
    $('#simulate-passkey').disabled = true;
    $('#verify-hardware-passkey').disabled = true;
    showToast(code + ' · authorization rejected');
  }

  function expectedConfirmCode() {
    if (live.mintState === 'refused') return null;
    return (live.challenge && typeof live.challenge.confirm_code === 'number') ? live.challenge.confirm_code : 42;
  }

  function confirmWearableNumber(value) {
    if (ui.activeModal !== 'ceremony-layer' || ui.ceremonyMode !== 'release' || !isHidden($('#receipt-view'))) return;
    if (!bindingUnchanged()) {
      rejectAuthorization('ARTIFACT_OR_POLICY_CHANGED');
      return;
    }
    if (snapshot.releaseState.type !== 'authorizing') {
      showToast('A ready release gate is required.');
      return;
    }
    if (!ui.passkeyVerified) {
      $('#ceremony-message').textContent = 'Passkey verification (or rehearsal check) is required before number matching.';
      return;
    }
    if (value !== expectedConfirmCode()) {
      rejectAuthorization('CONFIRM_CODE_MISMATCH');
      return;
    }
    if (!ensureReady()) {
      rejectAuthorization(snapshot.failure || 'REVIEW_BLOCKED');
      return;
    }
    finalizeRelease();
  }

  async function handleHardwarePasskeyVerify() {
    if (!bindingUnchanged()) {
      rejectAuthorization('ARTIFACT_OR_POLICY_CHANGED');
      return;
    }
    if (snapshot.releaseState.type !== 'authorizing') {
      showToast('Release gate is not in authorizing state.');
      return;
    }
    if (!live.connected || !live.covenantSigned) {
      $('#ceremony-message').className = 'ceremony-message error';
      $('#ceremony-message').textContent = live.connected
        ? 'COVENANT_SIGNATURE_REQUIRED: Sign the 95/5 Founder Covenant above before hardware passkey release authorization, or use Rehearsal check.'
        : 'LIVE_ANCHOR_UNVERIFIED: Offline specimen cannot verify a live Covenant or hardware passkey. Use Rehearsal check.';
      return;
    }
    const seq = ui.ceremonySeq;
    const sdk = window.CompliAheadSensorSDK;
    const challengeId = live.challenge && live.challenge.challenge_b64url;
    if (!sdk || typeof sdk.enrollAndAssertHardwarePasskey !== 'function' || !challengeId) {
      $('#ceremony-message').className = 'ceremony-message error';
      $('#ceremony-message').textContent = 'Hardware WebAuthn challenge unavailable in this context. Enroll a key or use Rehearsal check.';
      return;
    }
    const assertion = await sdk.enrollAndAssertHardwarePasskey(live.rpId, challengeId);
    if (seq !== ui.ceremonySeq || ui.activeModal !== 'ceremony-layer' || ui.ceremonyMode !== 'release') return;
    if (!assertion || !assertion.verified) {
      $('#ceremony-message').className = 'ceremony-message error';
      $('#ceremony-message').textContent = 'WebAuthn assertion unavailable (' + ((assertion && assertion.reason) || 'NO_CREDENTIAL') + '). Enroll a guardian key first or use Rehearsal check.';
      return;
    }
    try {
      const verifyRes = await apiPost('/api/verify-passkey', {
        challenge_b64url: challengeId,
        webauthn_assertion: assertion
      });
      if (seq !== ui.ceremonySeq || ui.activeModal !== 'ceremony-layer' || ui.ceremonyMode !== 'release') return;
      if (verifyRes.status === 200 && verifyRes.body && verifyRes.body.verified === true) {
        ui.passkeyVerified = true;
        ui.passkeyMode = 'HARDWARE_WEBAUTHN';
        $('#verify-hardware-passkey').disabled = true;
        $('#simulate-passkey').disabled = true;
        $('#ceremony-message').className = 'ceremony-message success';
        $('#ceremony-message').textContent = 'Server-verified ES256 hardware passkey (' + (verifyRes.body.credential_id || 'guardian') + '). Confirm code ' + expectedConfirmCode() + ' on paired device.';
      } else {
        const reason = (verifyRes.body && verifyRes.body.reason) || ('HTTP_' + verifyRes.status);
        $('#ceremony-message').className = 'ceremony-message error';
        $('#ceremony-message').textContent = 'Server cryptographic passkey check failed (' + reason + '). Enroll an approved guardian key first.';
      }
    } catch (_err) {
      if (seq !== ui.ceremonySeq) return;
      $('#ceremony-message').className = 'ceremony-message error';
      $('#ceremony-message').textContent = 'Unable to reach /api/verify-passkey for cryptographic verification.';
    }
  }

  async function handleHardwarePasskeyEnroll() {
    const sdk = window.CompliAheadSensorSDK;
    if (!sdk || typeof sdk.registerHardwarePasskey !== 'function') {
      showToast('WebAuthn SDK unavailable in this browser.');
      return;
    }
    const res = await sdk.registerHardwarePasskey(live.rpId, live.csrfToken);
    const ttyBox = $('#passkey-tty-box');
    const tktId = (res && (res.stepup_ticket_id || (res.server_response && res.server_response.stepup_ticket_id))) || 'PENDING_TICKET';
    if (res && res.awaiting_tty_approval) {
      ttyBox.textContent = 'TTY Step-Up Required (' + tktId + '):\n' + res.approve_command + '\nAfter approving at a physical terminal, click Enroll Guardian Key again.';
      setHidden(ttyBox, false);
      $('#ceremony-message').className = 'ceremony-message';
      $('#ceremony-message').textContent = 'Guardian key pending physical TTY step-up ticket ' + tktId + '.';
    } else if (res && res.enrolled) {
      setHidden(ttyBox, true);
      $('#ceremony-message').className = 'ceremony-message success';
      $('#ceremony-message').textContent = 'Guardian passkey enrolled (' + res.credential_id + '). Click Verify Touch ID / Passkey.';
      showToast('Guardian passkey enrolled.');
    } else {
      $('#ceremony-message').className = 'ceremony-message error';
      $('#ceremony-message').textContent = 'Enrollment unavailable: ' + ((res && res.reason) || 'WEBAUTHN_UNSUPPORTED');
    }
  }

  function makeReceiptEnvelope() {
    const isRehearsal = ui.passkeyMode === 'LOCAL_REHEARSAL_ONLY';
    const covStatus = !live.connected ? 'UNKNOWN_OFFLINE' : (live.covenantSigned ? 'VERIFIED' : 'UNSIGNED');
    return {
      schema: 'compliAhead.localGateReceipt.v5',
      receiptId: snapshot.releaseState.receiptId,
      rehearsal: isRehearsal,
      challengeTicket: isRehearsal ? 'LOCAL_REHEARSAL' : ((live.challenge && live.challenge.ticket_id) || 'LOCAL_REHEARSAL'),
      releaseIdentity: Object.assign({}, snapshot.identity),
      expectedRevision: ui.ceremonyBinding ? ui.ceremonyBinding.expectedRevision : snapshot.revision,
      assuranceMode: ui.passkeyMode,
      covenant: {
        signed: Boolean(live.connected && live.covenantSigned),
        status: covStatus,
        payloadSha256: (live.connected && live.covenantSigned && live.covenantSha256) ? live.covenantSha256 : null
      },
      wormAnchor: Object.assign({ status: 'NOT_VERIFIED' }, ui.anchorVerification || {}),
      verification: {
        localBinderMerkle: 'RFC6962_SHA256',
        tamperEvidentLocalLog: 'LOCAL_WORM_LEDGER',
        conformity: 'NOT_CLAIMED',
        independentThirdPartyVerification: 'NOT_CLAIMED'
      }
    };
  }

  function showReceipt() {
    stopChallengePoll();
    setHidden($('#release-view'), true);
    setHidden($('#onboard-view'), true);
    setHidden($('#receipt-view'), false);
    setHidden($('#watch-card'), true);
    setAttr($('#ceremony-sheet'), 'aria-labelledby', 'receipt-heading');
    ui.receiptEnvelope = makeReceiptEnvelope();
    $('#receipt-project-title').textContent = live.workspaceName || snapshot.identity.project || 'Local Workspace';
    $('#receipt-commit').textContent = 'Digest ' + snapshot.identity.artifactDigest.slice(7, 19);
    $('#receipt-assurance-fact').textContent = 'Assurance mode: ' + ui.passkeyMode;
    $('#receipt-json').textContent = JSON.stringify(ui.receiptEnvelope, null, 2);
    setReceiptFace('front');
  }

  function setReceiptFace(face) {
    ui.receiptFace = face;
    setAttr($('#receipt-card'), 'data-face', face);
    setAttr($('#receipt-front'), 'aria-hidden', String(face !== 'front'));
    setAttr($('#receipt-back'), 'aria-hidden', String(face !== 'back'));
    $('#flip-receipt').textContent = face === 'front' ? 'View proof details' : 'Back to receipt';
    $('#copy-json').disabled = face !== 'back';
  }

  function applyScene(sceneName, persist = false) {
    const valid = ['glacier', 'midnight', 'graphite'].includes(sceneName) ? sceneName : 'glacier';
    ui.scene = valid;
    setAttr(document.body, 'data-scene', valid);
    $$('.material-choice').forEach((item) => setAttr(item, 'aria-checked', String(getAttr(item, 'data-scene-choice') === valid)));
    if (persist) persistOnboardingState({ scene: valid });
  }

  let draftSaveChain = Promise.resolve(false);

  function persistOnboardingState(patch = {}) {
    const cleanPatch = Object.assign({}, patch);
    const run = async () => {
      try {
        const res = await apiPost('/api/autopilot/onboarding-state', { state: cleanPatch });
        const confirmed = res.body?.onboarding_state;
        return res.status === 200 && res.body?.ok === true && confirmed &&
          Object.entries(cleanPatch).every(([key, value]) => confirmed[key] === value);
      } catch (_err) {
        return false;
      }
    };
    draftSaveChain = draftSaveChain.then(run, run);
    return draftSaveChain;
  }

  function renderCovenantGate() {
    const pill = $('#covenant-gate-pill');
    const summary = $('#covenant-gate-summary');
    const form = $('#covenant-sign-form');
    if (!pill || !summary || !form) return;
    if (live.covenantSigned) {
      pill.className = 'pill ready';
      pill.textContent = 'Signed · HMAC bound';
      const shaTag = live.covenantSha256 ? ' · sha256:' + live.covenantSha256.slice(0, 12) + '…' : '';
      summary.textContent = 'Signed by ' + (live.covenantSigner || 'accountable human') + shaTag;
      setHidden(form, true);
    } else {
      pill.className = 'pill attention';
      pill.textContent = 'Unsigned · Required for hardware release';
      summary.textContent = 'Sign the HMAC-bound 95/5 Human-AI Compliance Covenant here before hardware release authorization (rehearsal checks remain available).';
      setHidden(form, false);
    }
  }

  async function handleGateCovenantSign() {
    const nameVal = (($('#cov-human-name') && $('#cov-human-name').value) || '').trim();
    const emailVal = (($('#cov-human-email') && $('#cov-human-email').value) || '').trim();
    const confirmVal = (($('#cov-confirm-input') && $('#cov-confirm-input').value) || '').trim();
    const seq = ui.ceremonySeq;
    const preservedCoreMode = ['customize_sections', 'bring_your_own'].includes(live.coreValuesMode)
      ? live.coreValuesMode
      : (ui.beliefs ? 'founder_default' : 'statutory_floor_only');
    try {
      const res = await apiPost('/api/questionnaire-evaluate', {
        compliance_tier: live.complianceTier || 'shield',
        core_values_mode: preservedCoreMode,
        accountable_human_name: nameVal,
        accountable_human_email: emailVal,
        covenant_confirmation: confirmVal,
        sign_covenant: true
      });
      if (seq !== ui.ceremonySeq) return;
      if (res.status === 200 && res.body && res.body.covenant_persisted === true) {
        live.covenantSigned = true;
        live.coreValuesMode = String(res.body.core_values_mode || preservedCoreMode);
        live.covenantSha256 = String((res.body.signed_covenant && res.body.signed_covenant.covenant_payload_sha256) || '');
        live.covenantSigner = String((res.body.accountable_human && res.body.accountable_human.name) || nameVal);
        renderCovenantGate();
        if (ui.activeModal === 'ceremony-layer' && ui.ceremonyMode === 'release') {
          ui.ceremonyAnchorPromise = fetchLiveAnchor().then((a) => {
            if (seq === ui.ceremonySeq) renderAnchor('ceremony', a);
            return a;
          });
        }
        $('#ceremony-message').className = 'ceremony-message success';
        $('#ceremony-message').textContent = '95/5 Founder Covenant signed and persisted. Verify Touch ID / Passkey to authorize release.';
        showToast('95/5 Covenant signed at Release Gate.');
        return;
      }
      const reason = (res.body && (res.body.error || res.body.covenant_persist_blocker)) || ('HTTP_' + res.status);
      $('#ceremony-message').className = 'ceremony-message error';
      $('#ceremony-message').textContent = 'Covenant signature refused (' + reason + '). Provide name, email, and I ACCEPT.';
    } catch (_err) {
      $('#ceremony-message').className = 'ceremony-message error';
      $('#ceremony-message').textContent = 'Unable to reach /api/questionnaire-evaluate to sign Covenant.';
    }
  }

  function renderOnboarding() {
    $$('[data-phase]').forEach((button) => {
      if (Number(getAttr(button, 'data-phase')) === ui.onboardPhase) setAttr(button, 'aria-current', 'step');
      else button.removeAttribute('aria-current');
    });
    $$('[data-onboard-panel]').forEach((panel) => {
      setHidden(panel, Number(getAttr(panel, 'data-onboard-panel')) !== ui.onboardPhase);
    });
    $('#onboard-back').disabled = ui.onboardPhase === 0 || ui.savingPreferences;
    $$('#onboard-view button').forEach((button) => {
      if (button.id !== 'onboard-back') button.disabled = ui.savingPreferences;
    });
    $('#onboard-next-label').textContent = ui.onboardPhase === 2 ? 'Save preferences' : 'Continue';
    setAttr($('#beliefs-toggle'), 'aria-checked', String(ui.beliefs));
    setHidden($('#beliefs-details'), !ui.beliefs);
  }

  async function runBrandCheck() {
    const candidate = ($('#brand-input').value || '').trim() || 'CompliAhead';
    $('#brand-value').textContent = candidate;
    try {
      const res = await apiPost('/api/shield-studio', { candidate_brand: candidate });
      if (res.status === 200 && res.body && res.body.phonetics) {
        const ph = res.body.phonetics;
        const comps = Array.isArray(ph.comparisons) ? ph.comparisons : [];
        const top = comps[0];
        $('#brand-ipa').textContent = 'IPA: /' + (ph.ipa_phones || '') + '/ · Soundex ' + (ph.soundex || '--');
        $('#brand-phonetics-meta').textContent = top
          ? 'Nearest mark: ' + top.mark + ' (distance ' + top.ipa_distance + ', risk ' + top.risk_level + ')'
          : 'Phonetic screen complete.';
        showToast('Live phonetic screen completed — not legal trademark clearance.');
        return;
      }
    } catch (_err) {
      // Fall through to message below.
    }
    showToast('Limited search results — not legal trademark clearance.');
  }

  const sectionLabels = new Map([
    ['SECTIONS_PRESENT', 'Expected sections present'],
    ['SECTIONS_MISSING', 'Expected sections missing'],
    ['NOT_IN_BINDER', 'Not included in this binder'],
    ['UNPARSEABLE', 'Report unreadable']
  ]);

  function matchesVisibleReports(files) {
    const expected = new Map(Object.values(live.deliverablesByKey).map(
      item => ['audit_binder/' + item.filename, item.sha256]));
    if (!expected.size || !Array.isArray(files)) return false;
    for (const row of files) {
      if (!row?.path?.startsWith('audit_binder/')) continue;
      if (!expected.has(row.path) || !/^[a-f0-9]{64}$/.test(row.recorded) ||
          row.recorded !== expected.get(row.path)) return false;
      expected.delete(row.path);
    }
    return expected.size === 0;
  }

  async function runAuditorVerify() {
    if (!live.scanKey) return;
    const request = resetAuditor('Checking the saved binder…');
    try {
      const res = await apiPost('/api/auditor/verify-binder', { use_local_binder: true });
      if (request !== live.auditorRequest) return;
      const out = res.body;
      if (res.status !== 200 || out?.error || typeof out?.digests_ok !== 'boolean' ||
          !Array.isArray(out.clauses) || !out.clauses.length) {
        throw new Error('Verification unavailable');
      }
      if (!matchesVisibleReports(out.files)) {
        resetAuditor('Could not match these reports to the saved scan. Refresh Studio and verify again.');
        return;
      }
      const checks = [
        out.digests_ok ? 'File hashes match the manifest.' : 'File hashes do not match the manifest.',
        out.worm_chain?.reason === 'EMPTY_LEDGER' ? 'No ledger checkpoints to verify.' :
          out.chain_binding_ok === true ? 'Ledger history verified.' : 'Ledger history unverified.',
        out.integrity_ok === true && out.digests_ok && out.chain_binding_ok === true
          ? 'Binder integrity verified.' : 'Binder integrity unconfirmed.'
      ];
      if (out.draft_inventory_ok === false) checks.push('Report list does not match the saved markets, scope or files. Scan again.');
      if (out.project_review_draft) checks.push('Project draft. Frameworks have not been assessed.');
      $('#auditor-summary-copy').textContent = checks.join(' ');
      const tbody = $('#auditor-table-body');
      for (const clause of out.clauses) {
        const tr = document.createElement('tr');
        const name = document.createElement('td');
        const result = document.createElement('td');
        name.textContent = clause?.framework || clause?.filename || 'Unknown report';
        result.textContent = clause?.missing_sections?.includes('scan_consistency')
          ? 'Scan details missing or inconsistent' : out.project_review_draft && clause?.status === 'SECTIONS_PRESENT'
          ? 'Draft sections present' : sectionLabels.get(clause?.status) || 'Section check unavailable';
        tr.appendChild(name);
        tr.appendChild(result);
        tbody.appendChild(tr);
      }
    } catch (_err) {
      if (request !== live.auditorRequest) return;
      resetAuditor('Verification unavailable. Sync the binder and try again.');
      await syncLiveWorkspace();
    }
  }

  function setStudioTab(tab, focus = false) {
    if (!['binder', 'brand', 'auditor'].includes(tab)) return;
    ui.studioTab = tab;
    $$('[data-studio-tab]').forEach((button) => {
      const active = getAttr(button, 'data-studio-tab') === tab;
      setAttr(button, 'aria-selected', String(active));
      button.tabIndex = active ? 0 : -1;
      if (active && focus) button.focus();
    });
    ['binder', 'brand', 'auditor'].forEach((id) => setHidden($('#studio-' + id), id !== tab));
    if (tab === 'auditor') runAuditorVerify();
  }

  function setPreview(mode) {
    ui.previewMode = mode;
    setHidden($('#island-diff-preview'), mode !== 'diff');
    setHidden($('#island-artifact-preview'), mode !== 'artifact');
    $$('[data-preview]').forEach((button) => {
      setAttr(button, 'aria-pressed', String(getAttr(button, 'data-preview') === mode));
    });
  }

  function invalidateCeremonyIfNeeded() {
    if (ui.activeModal === 'ceremony-layer' && ui.ceremonyMode === 'release' && !bindingUnchanged() && isHidden($('#receipt-view'))) {
      rejectAuthorization('ARTIFACT_OR_POLICY_CHANGED');
    }
  }

  async function changeStudioWorker() {
    const action = live.workerAction;
    if (!action || !live.connected || live.workerPending) return;
    const status = $('#scope-worker-status');
    live.workerPending = true;
    status.textContent = 'Checking monitoring…';
    render();
    let result;
    try {
      result = action === 'start'
        ? await apiPost('/api/autopilot/toggle-service', { enable: true, dry_os_register: true })
        : await apiPost('/api/autopilot/toggle-service', { enable: false, dry_os_register: true });
    } catch (_) {
      // A lost response can follow a completed change. Read the result once.
    }
    const refreshed = await syncLiveWorkspace();
    live.workerPending = false;
    const confirmed = refreshed && result?.status === 200 && result.body?.ok === true &&
      (action === 'stop' ? live.workerState === 'idle' && live.workerAction === 'start' :
        live.workerAction === 'stop' && ['running', 'starting', 'waiting'].includes(live.workerState));
    render();
    if (!confirmed) status.textContent = 'Change unconfirmed. Check monitoring in Organizer.';
  }

  async function applyAdversary(action) {
    switch (action) {
      case 'mutate': {
        snapshot.revision += 1;
        snapshot.identity.artifactDigest = 'sha256:' + String(snapshot.revision).padStart(2, '0') + 'ac472dc89e06b35fd0bc3a3f1e0e4';
        snapshot.failure = 'ARTIFACT_OR_POLICY_CHANGED';
        state('blocked', { code: snapshot.failure });
        invalidateCeremonyIfNeeded();
        showToast('Commit digest changed; bound review invalidated.');
        break;
      }
      case 'stale':
        snapshot.scanAgeMinutes = 37;
        snapshot.monitoring = 'stale';
        snapshot.failure = 'SCAN_STALE';
        state('blocked', { code: snapshot.failure });
        showToast('Rehearsal only. Simulated scan age is 37 minutes.');
        break;
      case 'pause': {
        const paused = snapshot.monitoring !== 'paused';
        snapshot.monitoring = paused ? 'paused' : 'active';
        if (paused) {
          snapshot.failure = 'MONITORING_PAUSED';
          state('blocked', { code: snapshot.failure });
        } else if (!guardReason()) {
          snapshot.failure = null;
          state('ready_for_review');
        } else {
          render();
        }
        showToast(paused ? 'Rehearsal paused. Studio monitoring is unchanged.' : 'Rehearsal resumed. Studio monitoring is unchanged.');
        break;
      }
      case 'revoke':
        snapshot.repositoryPermission = 'revoked';
        snapshot.failure = 'REPO_PERMISSION_REVOKED';
        state('blocked', { code: snapshot.failure });
        showToast('Rehearsal only. Repository permissions are unchanged.');
        break;
      case 'eco': {
        const toggle = $('#eco-toggle');
        if (toggle.disabled) break;
        const targetMode = snapshot.eco ? 'all_cores' : 'balanced';
        toggle.disabled = true;
        try {
          const res = await apiPost('/api/autopilot/cpu-mode', { cpu_mode: targetMode });
          if (res.status !== 200 || res.body?.ok !== true || res.body.service?.cpu_mode !== targetMode) {
            throw new Error('Unconfirmed CPU setting');
          }
          snapshot.eco = targetMode === 'balanced';
          render();
          showToast(snapshot.eco ? 'Balanced CPU mode saved.' : 'Parallel CPU mode saved.');
        } catch (_err) {
          showToast('Could not confirm the CPU setting. Refresh status and try again.');
        } finally {
          toggle.disabled = false;
        }
        break;
      }
      case 'refresh':
        showToast(await syncLiveWorkspace() ? 'Saved status refreshed.' : 'Could not refresh status. Try again.');
        break;
      case 'reset':
        snapshot = createReleaseSnapshot();
        ui.passkeyVerified = false;
        ui.passkeyMode = 'NONE';
        await syncLiveWorkspace();
        state('ready_for_review');
        showToast('Rehearsal reset. Studio monitoring is unchanged.');
        break;
    }
  }

  function updateCommandList() {
    const q = ($('#command-input').value || '').trim().toLowerCase();
    const items = $$('.command-item');
    items.forEach((item) => {
      const hay = ((getAttr(item, 'data-search') || '') + ' ' + item.textContent).toLowerCase();
      setHidden(item, Boolean(q) && !hay.includes(q));
    });
    const visible = items.filter((item) => !isHidden(item));
    ui.activeCommand = 0;
    items.forEach((item) => setAttr(item, 'data-active', String(item === visible[0])));
    setAttr($('#command-list'), 'aria-label', visible.length + ' matching commands');
  }

  function moveCommand(direction) {
    const visible = $$('.command-item').filter((item) => !isHidden(item));
    if (!visible.length) return;
    const current = visible.findIndex((item) => getAttr(item, 'data-active') === 'true');
    ui.activeCommand = (current + direction + visible.length) % visible.length;
    $$('.command-item').forEach((item) => setAttr(item, 'data-active', String(item === visible[ui.activeCommand])));
    visible[ui.activeCommand].scrollIntoView({ block: 'nearest' });
  }

  function runCommand(command) {
    const returnTo = ui.modalReturn || $('#menu-pill');
    closeModal(false);
    if (command === 'gate') openCeremony('release', returnTo);
    else if (command === 'onboarding') openCeremony('onboarding', returnTo);
    else if (command === 'scope') showUtility('scope', returnTo);
    else if (command === 'brand') { setLayout('islands'); setStudioTab('brand'); $('#brand-input').focus(); }
    else if (command === 'auditor') { setLayout('islands'); setStudioTab('auditor'); }
    else if (command === 'c2pa') navigateTo('/sandbox/c2pa-media');
    else if (command === 'surfaces') navigateTo('/surfaces');
    else if (command === 'studio') navigateTo('/studio');
    else if (command === 'islands') setLayout('islands');
    else if (command === 'compact') setLayout('compact');
    else if (command === 'diff') openInspector('diff', 'ropa', returnTo);
    else if (EVIDENCE_DEFAULTS[command]) openInspector('document', command, returnTo);
  }

  function handleGlobalKeys(event) {
    const key = String(event.key || '');
    if ((event.metaKey || event.ctrlKey) && key.toLowerCase() === 'k') {
      event.preventDefault();
      if (ui.activeModal === 'spotlight-layer') closeModal();
      else openModal('spotlight-layer', document.activeElement);
      return;
    }
    if (key === 'Escape') {
      if (ui.activeModal) { event.preventDefault(); closeModal(); return; }
      if (ui.inspectorOpen) { event.preventDefault(); closeInspector(); return; }
      if (ui.layout === 'compact' && ui.popoverOpen && !isTauriPopover && !isTauriStudio) {
        event.preventDefault();
        ui.popoverOpen = false;
        render();
        $('#menu-pill').focus();
      }
      return;
    }
    if (ui.activeModal === 'spotlight-layer' && ['ArrowDown', 'ArrowUp', 'Enter'].includes(key)) {
      event.preventDefault();
      if (key === 'ArrowDown') moveCommand(1);
      else if (key === 'ArrowUp') moveCommand(-1);
      else {
        const command = $$('.command-item').find((item) => !isHidden(item) && getAttr(item, 'data-active') === 'true');
        if (command) runCommand(getAttr(command, 'data-command'));
      }
      return;
    }
    if (key === 'Tab') {
      if (ui.activeModal) trapTab(event, $('#' + ui.activeModal));
      else if (ui.inspectorOpen) trapTab(event, $('#evidence-inspector'));
    }
  }

  $('#menu-pill').addEventListener('click', togglePopover);
  $('#open-scope').addEventListener('click', (ev) => showUtility('scope', ev.currentTarget || $('#open-scope')));
  $('#island-scope').addEventListener('click', (ev) => showUtility('scope', ev.currentTarget || $('#island-scope')));
  $('#open-materials').addEventListener('click', (ev) => showUtility('materials', ev.currentTarget || $('#open-materials')));
  $('#scope-worker').addEventListener('click', changeStudioWorker);
  $('#eco-toggle').addEventListener('click', () => applyAdversary('eco'));
  $('#export-zip').addEventListener('click', async () => {
    const previous = live.scanKey;
    if (!previous || !await syncLiveWorkspace() || previous !== live.scanKey) {
      showToast(live.scanKey ? 'The binder changed. Review the latest scan before exporting.' : live.scanNotice);
      return;
    }
    showToast('Requesting saved binder ZIP…');
    navigateTo('/api/autopilot/binder.zip');
  });
  $$('.binder-entry').forEach((button) => button.addEventListener('click', (ev) => {
    const id = getAttr(button, 'data-evidence');
    if (!live.deliverablesByKey[id]) return;
    const doc = EVIDENCE_DEFAULTS[id] || EVIDENCE_DEFAULTS.ropa;
    $('#island-artifact-title').textContent = doc.title;
    $('#island-artifact-description').textContent = doc.description;
    if (ui.layout === 'islands') {
      setPreview('artifact');
      loadDeliverableDetail(id);
      showToast('Inspecting ' + doc.title + ' in island reading well.');
      return;
    }
    openInspector('document', id, ev.currentTarget || button);
  }));
  $('#inspect-diff').addEventListener('click', (ev) => openInspector('diff', 'ropa', ev.currentTarget || $('#inspect-diff')));
  $('#island-inspect-diff').addEventListener('click', () => {
    if (ui.layout === 'islands') {
      setPreview('diff');
      loadStagedFixPreview();
      showToast('Showing staged unified diff in island reading well.');
      return;
    }
    openInspector('diff', 'ropa', $('#island-inspect-diff'));
  });
  $('#apply-staged-fix').addEventListener('click', promoteStagedFix);
  $('#authorize-release').addEventListener('click', (ev) => openCeremony('release', ev.currentTarget || $('#authorize-release')));
  $('#island-authorize').addEventListener('click', (ev) => openCeremony('release', ev.currentTarget || $('#island-authorize')));
  $('#open-setup').addEventListener('click', (ev) => openCeremony('onboarding', ev.currentTarget || $('#open-setup')));
  $('#expand-islands').addEventListener('click', () => setLayout('islands'));
  $('#collapse-islands').addEventListener('click', () => setLayout('compact'));
  $('#open-command').addEventListener('click', (ev) => openModal('spotlight-layer', ev.currentTarget || $('#open-command')));
  $('#island-command').addEventListener('click', (ev) => openModal('spotlight-layer', ev.currentTarget || $('#island-command')));
  $('#close-inspector').addEventListener('click', () => closeInspector());
  $('#inspector-review').addEventListener('click', () => {
    const src = ui.inspectorReturn || $('#menu-pill');
    if (ui.inspectorMode === 'diff') openCeremony('release', src);
    else showUtility('scope', src);
  });
  $('#command-input').addEventListener('input', updateCommandList);
  $$('.command-item').forEach((button) => button.addEventListener('click', () => runCommand(getAttr(button, 'data-command'))));
  $('#close-utility').addEventListener('click', () => closeModal());
  $('#utility-done').addEventListener('click', () => closeModal());
  $('#close-ceremony').addEventListener('click', () => closeModal());
  $$('.material-choice').forEach((button) => button.addEventListener('click', () => {
    applyScene(getAttr(button, 'data-scene-choice') || 'glacier', true);
  }));
  $$('.material-choice').forEach((button) => button.addEventListener('keydown', (event) => {
    if (!['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(event.key)) return;
    event.preventDefault();
    const choices = $$('.material-choice');
    const shift = ['ArrowRight', 'ArrowDown'].includes(event.key) ? 1 : -1;
    const next = choices[(choices.indexOf(button) + shift + choices.length) % choices.length];
    next.focus();
    next.click();
  }));
  $('#opaque-toggle').addEventListener('click', () => {
    const active = getAttr(document.body, 'data-opaque') !== 'true';
    setAttr(document.body, 'data-opaque', String(active));
    setAttr($('#opaque-toggle'), 'aria-checked', String(active));
  });
  $('#motion-toggle').addEventListener('click', () => {
    const active = getAttr(document.body, 'data-reduced-motion') !== 'true';
    setAttr(document.body, 'data-reduced-motion', String(active));
    setAttr($('#motion-toggle'), 'aria-checked', String(active));
  });
  $$('[data-adversary]').forEach((button) => button.addEventListener('click', () => applyAdversary(getAttr(button, 'data-adversary'))));
  $$('[data-release-state]').forEach((button) => button.addEventListener('click', () => {
    const kind = getAttr(button, 'data-release-state');
    if (kind === 'ready_for_review' && !ensureReady()) {
      showToast('Conditions must be restored before review.');
      return;
    }
    snapshot.failure = kind === 'blocked' ? 'STATE_CONTROLLER_BLOCK' : null;
    state(kind, { code: snapshot.failure });
    showToast('ReleaseSnapshot state: ' + kind);
  }));
  if ($('#sign-gate-covenant')) $('#sign-gate-covenant').addEventListener('click', handleGateCovenantSign);
  $('#verify-hardware-passkey').addEventListener('click', handleHardwarePasskeyVerify);
  $('#enroll-hardware-passkey').addEventListener('click', handleHardwarePasskeyEnroll);
  $('#simulate-passkey').addEventListener('click', () => {
    if (!bindingUnchanged()) {
      rejectAuthorization('ARTIFACT_OR_POLICY_CHANGED');
      return;
    }
    if (snapshot.releaseState.type !== 'authorizing') {
      showToast('Release gate not authorizing.');
      return;
    }
    stopChallengePoll();
    ui.passkeyVerified = true;
    ui.passkeyMode = 'LOCAL_REHEARSAL_ONLY';
    $('#simulate-passkey').disabled = true;
    $('#ceremony-message').className = 'ceremony-message success';
    $('#ceremony-message').textContent = 'Rehearsal check recorded. Select matching code ' + expectedConfirmCode() + ' on the paired-device miniature.';
  });
  $('#mutate-during-ceremony').addEventListener('click', () => applyAdversary('mutate'));
  $('#cameraless-toggle').addEventListener('click', () => {
    const panel = $('#cameraless-panel');
    const nextHidden = !isHidden(panel);
    setHidden(panel, nextHidden);
    setAttr($('#cameraless-toggle'), 'aria-expanded', String(!nextHidden));
  });
  $$('#watch-card [data-number]').forEach((button) => button.addEventListener('click', () => {
    confirmWearableNumber(Number(getAttr(button, 'data-number')));
  }));
  $('#flip-receipt').addEventListener('click', () => setReceiptFace(ui.receiptFace === 'front' ? 'back' : 'front'));
  $('#copy-json').addEventListener('click', async () => {
    if (!ui.receiptEnvelope) return;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(JSON.stringify(ui.receiptEnvelope, null, 2));
        showToast('Receipt JSON copied.');
        return;
      }
    } catch (_err) {
      // Fall through below.
    }
    showToast('Clipboard unavailable; select JSON from receipt back.');
  });
  $$('[data-phase]').forEach((button) => button.addEventListener('click', () => {
    ui.onboardPhase = Number(getAttr(button, 'data-phase'));
    renderOnboarding();
  }));
  $('#onboard-back').addEventListener('click', () => {
    ui.onboardPhase = Math.max(0, ui.onboardPhase - 1);
    renderOnboarding();
  });
  async function saveQuickPreferences(openProject) {
    if (ui.savingPreferences) return;
    const seq = ui.ceremonySeq;
    ui.savingPreferences = true;
    $('#onboard-save-error').textContent = '';
    renderOnboarding();
    const patch = { quick_setup_completed: true, beliefs_enabled: ui.beliefs, scene: ui.scene };
    if (!['customize_sections', 'bring_your_own'].includes(live.coreValuesMode)) {
      patch.core_values_mode = ui.beliefs ? 'founder_default' : 'statutory_floor_only';
    }
    const saved = await persistOnboardingState(patch);
    ui.savingPreferences = false;
    renderOnboarding();
    if (seq !== ui.ceremonySeq) return;
    if (!saved) {
      $('#onboard-save-error').textContent = 'Could not confirm your preferences. Please try again.';
      return;
    }
    live.preferencesSaved = true;
    if (openProject) {
      navigateTo('/onboarding');
      return;
    }
    closeModal(false);
    setLayout(isTauriStudio ? 'islands' : 'compact');
    showToast('Preferences saved. Open project setup to choose files and run a scan.');
  }

  $('#onboard-project').addEventListener('click', () => saveQuickPreferences(true));
  $('#onboard-next').addEventListener('click', () => {
    if (ui.onboardPhase < 2) {
      ui.onboardPhase += 1;
      renderOnboarding();
    } else {
      saveQuickPreferences(false);
    }
  });
  $('#beliefs-toggle').addEventListener('click', () => {
    ui.beliefs = !ui.beliefs;
    live.coreValuesMode = ui.beliefs ? 'founder_default' : 'statutory_floor_only';
    renderOnboarding();
  });
  $$('[data-studio-tab]').forEach((button) => button.addEventListener('click', () => setStudioTab(getAttr(button, 'data-studio-tab'))));
  $$('[data-studio-tab]').forEach((button) => button.addEventListener('keydown', (event) => {
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    const tabs = ['binder', 'brand', 'auditor'];
    const idx = tabs.indexOf(getAttr(button, 'data-studio-tab'));
    const next = event.key === 'Home' ? 0 : event.key === 'End' ? 2 : (idx + (event.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length;
    setStudioTab(tabs[next], true);
  }));
  $$('[data-preview]').forEach((button) => button.addEventListener('click', () => setPreview(getAttr(button, 'data-preview'))));
  $('#brand-input').addEventListener('input', (ev) => {
    const value = (ev.target.value || '').trim() || 'Unnamed candidate';
    $('#brand-value').textContent = value;
  });
  $('#brand-check').addEventListener('click', runBrandCheck);
  $('#auditor-reverify').addEventListener('click', runAuditorVerify);
  window.addEventListener('compliahead:compliance-mode-changed', (ev) => {
    const mode = ev && ev.detail && ev.detail.compliance_mode;
    if (typeof mode === 'string' && mode) live.complianceTier = mode;
  });
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) syncLiveWorkspace();
  });
  window.addEventListener('pageshow', event => {
    if (event.persisted) syncLiveWorkspace();
  });
  document.addEventListener('keydown', handleGlobalKeys);
  $$('.overlay').forEach((overlay) => overlay.addEventListener('pointerdown', (ev) => {
    if (ev.target === overlay) closeModal();
  }));

  applyScene('glacier', false);
  setStudioTab('binder');
  setPreview('diff');
  render();
  syncLiveWorkspace();
  refreshPopoverAnchor();
})();
