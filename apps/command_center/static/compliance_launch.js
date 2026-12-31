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
    const label = $('#compliance-apply-label');
    $$('#compliance-mode-options [data-compliance-mode]').forEach((input) => {
      input.checked = input.value === mode;
      if (input.checked && label) {
        const name = input.closest('label').querySelector('strong').textContent;
        label.textContent = 'Apply ' + name;
      }
    });
  }

  function openChooser() {
    const modal = $('#compliance-launch-modal');
    if (!modal || modal.open) return;
    renderOptionSelection(activeState?.compliance_mode || selectedMode);
    setHidden($('#compliance-launch-error'), true);
    setHidden($('#cancel-compliance-mode'), activeState?.first_launch_required === true);
    setHidden(modal, false);
    const selected = modal.querySelector('input:checked');
    if (selected) selected.autofocus = true;
    modal.showModal();
    if (selected) selected.autofocus = false;
  }

  function closeChooser() {
    const modal = $('#compliance-launch-modal');
    if (modal?.open) modal.close();
    setHidden(modal, true);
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

  function findModeInput(mode) {
    return $$('#compliance-mode-options [data-compliance-mode]').find((el) => el.value === mode) || null;
  }

  function formatModeLabel(mode, spec) {
    const row = findModeInput(mode)?.closest('label');
    const tier = row?.querySelector('.ca-tier')?.textContent;
    const name = row?.querySelector('strong')?.textContent;
    return tier && name ? tier + ' · ' + name : String((spec && spec.short_label) || mode);
  }

  function renderState(data) {
    if (!data || data.ok !== true || !modes.has(data.compliance_mode) ||
        data.evaluation !== 'NOT_EVALUATED') throw new Error('Invalid settings response');
    activeState = data;
    resetCheck();
    const readout = $('#compliance-mode-readout');
    if (readout) readout.textContent = formatModeLabel(data.compliance_mode, data.mode_spec);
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
        const rules = Array.isArray(n.rule_ids) ? n.rule_ids.join(', ') : (n.rule_id || 'Compliance item');
        appendAlertCard(
          alertsBox,
          'Notify Only · ' + (n.title || rules),
          n.why_it_matters || (n.count ? n.count + ' item(s) logged during push. Open Studio (/studio?view=organizer) to remediate.' : 'Logged in WORM audit ledger.'),
          n.standard_ref || 'WORM Advisory Log'
        );
      });
      setHidden(alertsBox, blocks.length === 0 && notes.length === 0);
    }
    renderOptionSelection(data.compliance_mode);
  }

  // The tray and main windows share a project. Check again on return without
  // discarding a pending edit when the saved level is unchanged.
  function refreshVisibleMode() {
    if (!document.hidden && !$('#confirm-compliance-mode')?.disabled) return loadComplianceMode(true);
  }

  async function loadComplianceMode(refresh = false) {
    const request = ++modeRequest;
    const previous = activeState;
    const level = $('#compliance-mode-readout');
    if (!refresh) {
      activeState = null;
      resetCheck();
      if (level) level.textContent = 'Loading…';
    }
    try {
      const resp = await fetch('/api/compliance-mode', { credentials: 'same-origin', cache: 'no-store' });
      if (!resp.ok) throw new Error('Settings unavailable');
      const data = await resp.json();
      if (request !== modeRequest) return;
      if (refresh && previous && data?.ok === true && data.evaluation === 'NOT_EVALUATED' &&
          data.level_revision === previous.level_revision && data.compliance_mode === previous.compliance_mode &&
          data.selected === previous.selected) return;
      renderState(data);
      if (data.first_launch_required) openChooser();
      else if (refresh && previous?.first_launch_required && data.selected) closeChooser();
      else if ($('#compliance-launch-modal')?.open) setHidden($('#cancel-compliance-mode'), false);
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
        body: JSON.stringify({ compliance_mode: mode, level_revision: activeState?.level_revision, source: 'os_layer_launch_modal' }),
      });
      const data = await resp.json();
      if (request !== modeRequest) return;
      if (resp.status === 403) {
        if (errEl) {
          errEl.textContent = 'Lowering the compliance level requires step-up authorization (run compliahead profile ' + mode + ' at a local terminal).';
          setHidden(errEl, false);
        }
        await loadComplianceMode();
        return false;
      }
      if (!resp.ok || data?.selected !== true || data.first_launch_required !== false ||
          data.compliance_mode !== mode) throw new Error('Level not confirmed');
      renderState(data);
      closeChooser();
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
      verdict + ' · ' + ($('#compliance-mode-readout')?.textContent || ''),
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
    const modal = $('#compliance-launch-modal');
    if (modal) {
      modal.addEventListener('keydown', event => event.stopPropagation());
      modal.addEventListener('cancel', event => {
        event.preventDefault();
        if (!activeState?.first_launch_required && !$('#confirm-compliance-mode').disabled) {
          closeChooser();
        }
      });
      $('#cancel-compliance-mode').addEventListener('click', closeChooser);
      const options = $$('#compliance-mode-options [data-compliance-mode]');
      options.forEach(input => input.addEventListener('change', () => {
        if (input.checked) renderOptionSelection(input.value);
      }));
      const apply = $('#confirm-compliance-mode');
      apply.addEventListener('click', async () => {
        if (apply.disabled) return;
        const controls = [...options, apply, $('#cancel-compliance-mode')];
        controls.forEach(el => { el.disabled = true; });
        $('#compliance-apply-label').textContent = 'Applying…';
        try {
          if (activeState) await saveComplianceMode(selectedMode);
          else await loadComplianceMode();
        } finally {
          controls.forEach(el => { el.disabled = false; });
          renderOptionSelection(selectedMode);
          if (modal.open) modal.querySelector('input:checked')?.focus();
        }
      });
    }
    document.addEventListener?.('visibilitychange', refreshVisibleMode);
    window.addEventListener?.('focus', refreshVisibleMode);
    const openBtn = $('#open-compliance-level');
    if (openBtn) openBtn.addEventListener('click', openChooser);
    const toggleGateBtn = $('#toggle-gate-check');
    if (toggleGateBtn) {
      toggleGateBtn.addEventListener('click', () => {
        const panel = $('#gate-check-panel');
        if (panel) setHidden(panel, !panel.hidden);
      });
    }
    const runGateBtn = $('#run-gate-check');
    if (runGateBtn) runGateBtn.addEventListener('click', () => { runActionGateCheck(); });
  }

  window.CompliAheadComplianceMode = Object.freeze({
    reload: loadComplianceMode,
    getState: () => activeState,
    openChooser,
  });

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => { wireEvents(); loadComplianceMode(); });
  } else {
    wireEvents();
    loadComplianceMode();
  }
})();
