'use strict';
(() => {
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  let csrfToken = '';
  let selectedMode = 'shield';
  let activeState = null;
  let modeRequest = 0;
  let checkRequest = 0;
  const modes = new Set(['skip', 'shield', 'builder', 'enterprise', 'emergency']);

  const setHidden = (el, hide) => {
    if (!el) return;
    el.hidden = Boolean(hide);
    if (hide) el.setAttribute('hidden', '');
    else el.removeAttribute('hidden');
  };

  async function ensureCsrf() {
    if (csrfToken) return csrfToken;
    try {
      const resp = await fetch('/api/bootstrap-meta', { credentials: 'same-origin' });
      if (resp.ok) {
        const meta = await resp.json();
        csrfToken = String(meta.csrf_token || '');
      }
    } catch (_err) {
      csrfToken = '';
    }
    return csrfToken;
  }

  function renderOptionSelection(mode) {
    selectedMode = mode;
    $$('#compliance-mode-options [data-compliance-mode]').forEach((btn) => {
      const active = btn.getAttribute('data-compliance-mode') === mode;
      btn.setAttribute('aria-checked', active ? 'true' : 'false');
    });
  }

  function clearNode(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function appendAlertCard(container, title, body, foot) {
    const card = document.createElement('div');
    card.className = 'ca-alert-card';
    const strong = document.createElement('strong');
    strong.textContent = title;
    const p = document.createElement('div');
    p.textContent = body;
    const small = document.createElement('small');
    small.textContent = foot;
    card.appendChild(strong);
    card.appendChild(p);
    card.appendChild(small);
    container.appendChild(card);
  }

  function resetCheck() {
    checkRequest++;
    const box = $('#gate-check-result');
    if (box) clearNode(box);
    setHidden(box, true);
    const label = $('#compliance-readiness-label');
    if (label) label.textContent = activeState ? 'Action not checked' : 'Project settings unavailable';
  }

  function renderState(data) {
    if (!data || data.ok !== true || !modes.has(data.compliance_mode) ||
        data.evaluation !== 'NOT_EVALUATED') throw new Error('Invalid settings response');
    activeState = data;
    resetCheck();
    const readout = $('#compliance-mode-readout');
    const spec = data.mode_spec || {};
    if (readout) {
      readout.textContent = String(spec.short_label || data.compliance_mode);
    }
    const alertsBox = $('#compliance-live-alerts');
    if (alertsBox) {
      clearNode(alertsBox);
      const blocks = data.active_educational_guidance || [];
      const notes = data.active_notifications || [];
      blocks.forEach((g) => {
        appendAlertCard(
          alertsBox,
          'Blocked · ' + (g.title || g.rule_id || 'Rule'),
          (g.why_it_matters || '') + (g.how_to_fix ? ' Fix: ' + g.how_to_fix : ''),
          g.standard_ref || 'Shield / Policy Gate'
        );
      });
      notes.forEach((n) => {
        appendAlertCard(
          alertsBox,
          'Notify-Only · ' + (n.title || n.rule_id || 'Compliance Notice'),
          (n.why_it_matters || '') + (n.how_to_fix ? ' Fix: ' + n.how_to_fix : ''),
          (n.standard_ref || 'Compliance Alert') + ' · Workflow not blocked'
        );
      });
      setHidden(alertsBox, blocks.length === 0 && notes.length === 0);
    }
    renderOptionSelection(data.compliance_mode);
  }

  async function loadComplianceMode() {
    const request = ++modeRequest;
    const level = $('#compliance-mode-readout');
    activeState = null;
    resetCheck();
    if (level) level.textContent = 'Loading…';
    try {
      const resp = await fetch('/api/compliance-mode', { credentials: 'same-origin' });
      if (!resp.ok) throw new Error('Settings unavailable');
      const data = await resp.json();
      if (request !== modeRequest) return;
      renderState(data);
      const modal = $('#compliance-launch-modal');
      if (data.first_launch_required && modal) {
        setHidden(modal, false);
        const firstBtn = $('#compliance-mode-options [data-compliance-mode="shield"]');
        if (firstBtn && typeof firstBtn.focus === 'function') firstBtn.focus();
      }
    } catch (_err) {
      if (request !== modeRequest) return;
      activeState = null;
      if (level) level.textContent = 'Unavailable';
      resetCheck();
    }
  }

  async function saveComplianceMode(mode) {
    const request = ++modeRequest;
    resetCheck();
    const token = await ensureCsrf();
    if (request !== modeRequest) return;
    const errEl = $('#compliance-launch-error');
    if (errEl) {
      errEl.textContent = '';
      setHidden(errEl, true);
    }
    try {
      const resp = await fetch('/api/compliance-mode', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {'Content-Type': 'application/json', 'X-CompliAhead-CSRF': token},
        body: JSON.stringify({ compliance_mode: mode, source: 'os_layer_launch_modal' }),
      });
      const data = await resp.json();
      if (request !== modeRequest) return;
      if (!resp.ok) throw new Error('Save failed');
      renderState(data);
      setHidden($('#compliance-launch-modal'), true);
      window.dispatchEvent(new CustomEvent('compliahead:compliance-mode-changed', { detail: data }));
      return true;
    } catch {
      if (request !== modeRequest) return;
      if (errEl) {
        errEl.textContent = 'Could not confirm the project level. Check project settings and try again.';
        setHidden(errEl, false);
      }
      await loadComplianceMode();
      return false;
    }
  }

  async function runActionGateCheck() {
    resetCheck();
    const request = checkRequest;
    const box = $('#gate-check-result');
    if (!box) return;
    const label = $('#compliance-readiness-label');
    if (label) label.textContent = 'Checking action…';
    const cmd = String(($('#gate-check-cmd') || {}).value || '');
    const payloadText = String(($('#gate-check-payload') || {}).value || '');
    let data;
    try {
      const token = await ensureCsrf();
      if (request !== checkRequest) return;
      if (!cmd.trim() || !token || !activeState) throw new Error('Check unavailable');
      const resp = await fetch('/api/compliance-gate/evaluate', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {'Content-Type': 'application/json', 'X-CompliAhead-CSRF': token},
        body: JSON.stringify({ command_line: cmd, payload_text: payloadText, log_worm: true }),
      });
      data = await resp.json();
      if (request !== checkRequest) return;
      if (!resp.ok || data?.ok !== true || !activeState || data.compliance_mode !== activeState.compliance_mode ||
          typeof data.allowed !== 'boolean' || data.blocked !== !data.allowed ||
          typeof data.is_publishing_command !== 'boolean' ||
          data.evaluation !== (data.is_publishing_command ? 'preview' : 'NOT_A_RELEASE') ||
          !Array.isArray(data.blocking_reasons) || (data.allowed && data.blocking_reasons.length) ||
          ![data.notifications, data.educational_guidance].every(rows =>
            Array.isArray(rows) && rows.every(row => row && typeof row === 'object'))) {
        throw new Error('Check unavailable');
      }
    } catch {
      if (request !== checkRequest) return;
      if (label) label.textContent = 'Check unavailable';
      setHidden(box, false);
      appendAlertCard(box, 'Check unavailable', 'Review project settings and retry.', 'No decision recorded here.');
      return;
    }
    setHidden(box, false);
    const verdict = !data.allowed ? 'BLOCKED' : data.is_publishing_command ? 'ALLOWED' : 'NO RELEASE DETECTED';
    if (label) label.textContent = 'Action preview · ' + verdict;
    const noteCount = (data.notifications || []).length;
    const blockCount = (data.blocking_reasons || []).length;
    appendAlertCard(
      box,
      verdict + ' · mode=' + data.compliance_mode,
      'Blocking findings: ' + blockCount + ' · Notify-only alerts: ' + noteCount + ' · WORM seq: ' + (data.worm_seq_no || 0),
      data.conformity_note || 'Conformity: NOT CLAIMED'
    );
    (data.educational_guidance || []).forEach((g) => {
      appendAlertCard(box, 'Gated · ' + (g.title || g.rule_id), (g.why_it_matters || '') + ' Fix: ' + (g.how_to_fix || ''), g.standard_ref || '');
    });
    (data.notifications || []).forEach((n) => {
      appendAlertCard(box, 'Notice · ' + (n.title || n.rule_id), (n.why_it_matters || '') + ' Fix: ' + (n.how_to_fix || ''), n.standard_ref || '');
    });
  }

  function wireEvents() {
    for (const selector of ['#gate-check-cmd', '#gate-check-payload']) {
      const input = $(selector);
      if (input) input.addEventListener('input', resetCheck);
    }
    $$('#compliance-mode-options [data-compliance-mode]').forEach((btn) => {
      btn.addEventListener('click', () => renderOptionSelection(btn.getAttribute('data-compliance-mode') || 'shield'));
    });
    const confirmBtn = $('#confirm-compliance-mode');
    if (confirmBtn) confirmBtn.addEventListener('click', () => { saveComplianceMode(selectedMode); });
    const skipBtn = $('#skip-compliance-mode');
    if (skipBtn) skipBtn.addEventListener('click', () => { saveComplianceMode('skip'); });
    const openBtn = $('#open-compliance-level');
    if (openBtn) openBtn.addEventListener('click', () => setHidden($('#compliance-launch-modal'), false));
    const toggleGateBtn = $('#toggle-gate-check');
    if (toggleGateBtn) {
      toggleGateBtn.addEventListener('click', () => {
        const panel = $('#gate-check-panel');
        if (panel) setHidden(panel, !panel.hidden);
      });
    }
    const runGateBtn = $('#run-gate-check');
    if (runGateBtn) runGateBtn.addEventListener('click', () => { runActionGateCheck(); });
    document.addEventListener('keydown', (ev) => {
      const modal = $('#compliance-launch-modal');
      if (ev.key === 'Escape' && modal && !modal.hidden && activeState && !activeState.first_launch_required) {
        setHidden(modal, true);
      }
    });
  }

  window.CompliAheadComplianceMode = Object.freeze({
    reload: loadComplianceMode,
    getState: () => activeState,
    openChooser: () => setHidden($('#compliance-launch-modal'), false),
  });

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => { wireEvents(); loadComplianceMode(); });
  } else {
    wireEvents();
    loadComplianceMode();
  }
})();
