(function () {
  'use strict';

  const state = {
    wallpaper: 'glacier',
    simUser: 'returning',
    simRoute: '/',
    decisions: {
      routing: '1A',
      shell: '2A',
      onboarding: '3A',
      ceremony: '4A'
    },
    notes: ''
  };

  const LABELS = {
    routing: {
      '1A': '1A — Adaptive First-Run -> V5 OS-Layer Root (/studio + /?tab=... preserved)',
      '1B': '1B — Pure V5 Root Immediately (/ always serves V5; /studio for 5-tab)',
      '1C': '1C — Keep / as 6-Slide/5-Tab Studio, /os-layer explicit'
    },
    shell: {
      '2A': '2A — Pure Menu-Bar Guardian (ActivationPolicy::Accessory, zero Dock icon)',
      '2B': '2B — Hybrid Menu-Bar Tray + Persistent Dock Icon',
      '2C': '2C — On-Demand Deep-Link Window Only (no persistent tray)'
    },
    onboarding: {
      '3A': '3A — Progressive Two-Tier (15s 3-Step V5 Setup -> HMAC Covenant at Release Gate)',
      '3B': '3B — Full 6-Slide Cryptographic 95/5 Covenant Upfront on Day 0',
      '3C': '3C — Silent Statutory-Floor Start (zero modals until invoked)'
    },
    ceremony: {
      '4A': '4A — Focused Cmd+K Only + Touch ID Passkey & Paired Watch/Phone Code',
      '4B': '4B — Global macOS Hotkey (Ctrl+Opt+C) + Touch ID & Companion Code',
      '4C': '4C — Terminal-First Physical TTY Step-Up Primary'
    }
  };

  const SHORT_METRICS = {
    shell: {
      '2A': 'Menu-Bar Accessory',
      '2B': 'Tray + Dock Hybrid',
      '2C': 'On-Demand Window'
    },
    onboarding: {
      '3A': '15s V5 -> Gate Covenant',
      '3B': '6-Slide Covenant Day 0',
      '3C': 'Silent Statutory Start'
    },
    ceremony: {
      '4A': 'Touch ID + Watch Code',
      '4B': 'Ctrl+Opt+C + Touch ID',
      '4C': 'Physical TTY Primary'
    }
  };

  function $(selector) {
    return document.querySelector(selector);
  }

  function $$(selector) {
    return Array.prototype.slice.call(document.querySelectorAll(selector));
  }

  function resolveRouteOutcome() {
    const r = state.simRoute;
    const d1 = state.decisions.routing;
    const d3 = state.decisions.onboarding;
    const isFirst = state.simUser === 'first-run';

    if (r === '/os-layer') {
      return {
        target: '-> serves os_layer.html (400px Glass)',
        stageMode: 'popover',
        surfaceFile: 'os_layer.html',
        kicker: 'EXPLICIT OS-LAYER ROUTE · /os-layer',
        heading: 'Monitoring active · Quiet 400px Guardian',
        body: 'Direct menu-bar popover surface used by Tauri compliahead-os-popover and browser bookmarks.'
      };
    }

    if (r === '/?tab=quorum' || r === '/studio') {
      return {
        target: '-> serves index.html (Full 5-Tab Studio)',
        stageMode: 'full-window',
        surfaceFile: 'index.html (5-Tab)',
        kicker: 'BACKWARD-COMPATIBLE DEEP LINK · FULL STUDIO',
        heading: r === '/studio' ? 'Full 5-Tab Compliance Studio (/studio)' : 'Smart Query Preservation (/?tab=quorum)',
        body: 'All existing deep links, C2PA Studio, IPA Name Studio, and 5-tab power tools remain 100% intact without breaking tests or bookmarks.'
      };
    }

    // Bare GET /
    if (d1 === '1C') {
      return {
        target: '-> serves index.html (6-Slide / 5-Tab Window)',
        stageMode: 'full-window',
        surfaceFile: 'index.html',
        kicker: 'OPTION 1C · TRADITIONAL APPLICATION WINDOW',
        heading: isFirst ? '6-Slide Onboarding Deck (Full Window)' : 'Organizer & 5-Tab Command Center Window',
        body: 'Browser root / behaves like a full-page web app; you visit /os-layer separately for the V5 menu-bar glass layer.'
      };
    }

    if (d1 === '1A' && isFirst) {
      if (d3 === '3B') {
        return {
          target: '-> Day-0 redirect to 6-Slide 95/5 Covenant',
          stageMode: 'full-window',
          surfaceFile: 'index.html (Onboarding)',
          kicker: 'OPTION 1A + 3B · DAY-0 COVENANT CEREMONY',
          heading: '6-Slide Founder Covenant Required Before V5',
          body: 'First-run bare GET / completes the cryptographic HMAC Covenant and >=1.5s dwell upfront; all subsequent visits open V5 OS-Layer.'
        };
      }
      if (d3 === '3C') {
        return {
          target: '-> serves os_layer.html (Silent Statutory Start)',
          stageMode: 'popover',
          surfaceFile: 'os_layer.html',
          kicker: 'OPTION 1A + 3C · ZERO-PROMPT AMBIENT START',
          heading: 'Monitoring active immediately (Statutory Floor)',
          body: 'Day-0 opens straight into the quiet 400px V5 popover with zero modal sheets; Beliefs & Covenant stay available on demand.'
        };
      }
      return {
        target: '-> serves os_layer.html (3-Step Quick Sheet)',
        stageMode: 'popover',
        surfaceFile: 'os_layer.html (Step 1/3)',
        kicker: 'OPTION 1A + 3A · 15-SECOND GLASS SETUP SHEET',
        heading: '3-Step V5 Quick Setup -> Ambient Guardian',
        body: 'Day-0 opens a compact 3-step glass sheet (Scope + Optional Beliefs + Brand Screen); once saved, GET / always opens the quiet 400px popover.'
      };
    }

    return {
      target: '-> serves os_layer.html (400px Glass)',
      stageMode: 'popover',
      surfaceFile: 'os_layer.html',
      kicker: 'OPTICAL GLASS V5 · DEFAULT ROOT SURFACE',
      heading: 'Monitoring active · Quiet 400px Guardian',
      body: 'No SaaS sidebar or window chrome. Developer desktop remains visible; binder proofs, diffs, and release ceremonies appear progressively.'
    };
  }

  function buildBallotText() {
    const lines = [
      'ITEM 1 ARCHITECTURE & ROUTE DECISION BALLOT',
      '1. Entry Route (/): ' + LABELS.routing[state.decisions.routing],
      '2. macOS Shell Posture: ' + LABELS.shell[state.decisions.shell],
      '3. Onboarding & Covenant: ' + LABELS.onboarding[state.decisions.onboarding],
      '4. Shortcut & Step-Up: ' + LABELS.ceremony[state.decisions.ceremony],
      '5. Preferred Light Field: ' + state.wallpaper
    ];
    const trimmed = state.notes.trim();
    if (trimmed) {
      lines.push('6. Notes: ' + trimmed);
    }
    return lines.join('\n');
  }

  function render() {
    document.body.setAttribute('data-wallpaper', state.wallpaper);

    $$('.wp-btn').forEach(function (btn) {
      btn.setAttribute('aria-pressed', String(btn.getAttribute('data-wp') === state.wallpaper));
    });

    $$('.option-card').forEach(function (card) {
      const group = card.getAttribute('data-decision');
      const val = card.getAttribute('data-value');
      card.setAttribute('aria-checked', String(state.decisions[group] === val));
    });

    $$('[data-sim-user]').forEach(function (btn) {
      btn.setAttribute('aria-pressed', String(btn.getAttribute('data-sim-user') === state.simUser));
    });

    $$('[data-sim-route]').forEach(function (btn) {
      btn.setAttribute('aria-pressed', String(btn.getAttribute('data-sim-route') === state.simRoute));
    });

    const outcome = resolveRouteOutcome();
    $('#sim-url-text').textContent = 'http://localhost:8432' + state.simRoute;
    $('#sim-url-target').textContent = outcome.target;
    $('#sim-surface-stage').setAttribute('data-stage-mode', outcome.stageMode);
    $('#sim-surface-kicker').textContent = outcome.kicker;
    $('#sim-surface-heading').textContent = outcome.heading;
    $('#sim-surface-body').textContent = outcome.body;
    $('#sim-metric-surface').textContent = outcome.surfaceFile;
    $('#sim-metric-shell').textContent = SHORT_METRICS.shell[state.decisions.shell];
    $('#sim-metric-onboard').textContent = SHORT_METRICS.onboarding[state.decisions.onboarding];
    $('#sim-metric-ceremony').textContent = SHORT_METRICS.ceremony[state.decisions.ceremony];

    // Menu bar & Dock posture
    const shell = state.decisions.shell;
    const trayPill = $('#sim-tray-pill');
    const trayLabel = $('#sim-tray-label');
    const dockIcon = $('#sim-dock-ca');
    const dockCaption = $('#sim-dock-caption');

    if (shell === '2A') {
      trayPill.setAttribute('data-tray-hidden', 'false');
      trayLabel.textContent = 'CompliAhead · Active';
      dockIcon.hidden = true;
      dockCaption.textContent = 'Dock: 0 CompliAhead icons (Accessory Menu-Bar Mode)';
    } else if (shell === '2B') {
      trayPill.setAttribute('data-tray-hidden', 'false');
      trayLabel.textContent = 'CompliAhead · Active';
      dockIcon.hidden = false;
      dockCaption.textContent = 'Dock: Persistent app icon + Menu-Bar icon active';
    } else {
      trayPill.setAttribute('data-tray-hidden', 'true');
      trayLabel.textContent = 'Tray Inactive';
      dockIcon.hidden = outcome.stageMode !== 'full-window';
      dockCaption.textContent = 'Dock: On-demand only when invoked via CLI / IDE';
    }

    const hotkeyBadge = $('#sim-hotkey-badge');
    if (state.decisions.ceremony === '4B') {
      hotkeyBadge.textContent = 'Global ⌃⌥C + ⌘K';
    } else if (state.decisions.ceremony === '4C') {
      hotkeyBadge.textContent = 'TTY Step-Up Primary';
    } else {
      hotkeyBadge.textContent = '⌘K in popover (no OS collision)';
    }

    $('#ballot-output').textContent = buildBallotText();
  }

  function copyBallot() {
    const text = buildBallotText();
    const feedback = $('#copy-feedback');
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).then(function () {
        feedback.textContent = 'Copied! Paste directly into chat.';
      }, function () {
        feedback.textContent = 'Select text above and press Cmd+C.';
      });
    } else {
      feedback.textContent = 'Select text above and press Cmd+C.';
    }
  }

  $$('.wp-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      state.wallpaper = btn.getAttribute('data-wp') || 'glacier';
      render();
    });
  });

  $$('.option-card').forEach(function (card) {
    card.addEventListener('click', function () {
      const group = card.getAttribute('data-decision');
      const val = card.getAttribute('data-value');
      if (group && val && state.decisions[group]) {
        state.decisions[group] = val;
        $('#copy-feedback').textContent = '';
        render();
      }
    });
  });

  $$('[data-sim-user]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      state.simUser = btn.getAttribute('data-sim-user') || 'returning';
      render();
    });
  });

  $$('[data-sim-route]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      state.simRoute = btn.getAttribute('data-sim-route') || '/';
      render();
    });
  });

  $('#custom-notes').addEventListener('input', function (ev) {
    state.notes = ev.target.value || '';
    $('#copy-feedback').textContent = '';
    $('#ballot-output').textContent = buildBallotText();
  });

  $('#copy-ballot-btn').addEventListener('click', copyBallot);

  $('#reset-recommended-btn').addEventListener('click', function () {
    state.decisions.routing = '1A';
    state.decisions.shell = '2A';
    state.decisions.onboarding = '3A';
    state.decisions.ceremony = '4A';
    state.simUser = 'returning';
    state.simRoute = '/';
    $('#copy-feedback').textContent = 'Reset to recommended defaults.';
    render();
  });

  render();
})();
