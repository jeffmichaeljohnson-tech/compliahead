'use strict';
(() => {
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const specimen = {
    monitoring: 'active',
    eco: false,
    opaque: false,
    reducedMotion: false,
    scene: 'glacier',
    seamless: true,
    drawerMode: 'diff',
    activeDoc: null,
    lastTrigger: null,
    activeOverlay: null,
    overlayReturn: null,
    toastTimer: null
  };
  const documents = {
    ropa: { title:'GDPR Record of Processing', kicker:'GDPR / ROPA', subtitle:'Processing activities with linked source references.', preview:'An inspectable processing-activities draft assembled from selected records. A responsible reviewer must confirm accuracy, scope, and lawful basis.', scope:'Atlas / customer data', source:'atlas-api / schema inventory', checked:'2 minutes ago', state:'Updated / reviewable', status:'Updated', revision:'Draft / 04' },
    sbom: { title:'AI Software Bill of Materials', kicker:'SPDX 3.0 / AI-SBOM', subtitle:'A source-linked inventory for the selected release.', preview:'A structured component inventory that references declared software and AI assets. Coverage is limited to connected source observations.', scope:'Atlas / production', source:'atlas-api / dependency manifest', checked:'4 minutes ago', state:'Available / reviewable', status:'Available', revision:'Draft / 11' },
    soa: { title:'AI Management Statement', kicker:'ISO/IEC 42001 / SOA', subtitle:'Control applicability and evidence references.', preview:'A draft Statement of Applicability with evidence links. It does not establish ISO certification or completion of an assessment.', scope:'All selected projects', source:'controls / owner mappings', checked:'9 minutes ago', state:'Available / reviewable', status:'Available', revision:'Draft / 06' },
    annex: { title:'EU AI Act Technical File', kicker:'EU AI ACT / ANNEX IV', subtitle:'Technical documentation with an open applicability question.', preview:'A working technical file awaiting classification and applicability review. This specimen does not determine whether Annex IV requirements bind this project.', scope:'Applicability under review', source:'atlas-ai / model card draft', checked:'14 minutes ago', state:'Needs applicability review', status:'Needs review', revision:'Draft / 03' },
    oscal: { title:'Machine-Readable Controls', kicker:'NIST / OSCAL', subtitle:'Structured control and evidence mappings.', preview:'Machine-readable control mappings drawn from the selected baseline and current observations. Mapping availability is not verification of control effectiveness.', scope:'Atlas / baseline', source:'controls / oscal catalog', checked:'18 minutes ago', state:'Available / inspectable', status:'Available', revision:'Draft / 08' }
  };
  const workspace = $('#workspace');
  const inspector = $('#inspector');
  const overlayIds = ['scope-overlay','review-overlay','display-overlay'];
  const toggleLabel = (selector, value) => { $(selector).setAttribute('aria-checked', String(value)); };
  function showToast(message) {
    $('#toast-message').textContent = message;
    $('#toast').classList.add('visible');
    if (specimen.toastTimer) window.clearTimeout(specimen.toastTimer);
    specimen.toastTimer = window.setTimeout(() => $('#toast').classList.remove('visible'), 3400);
  }
  function focusables(root) {
    return $$('button:not(:disabled):not([hidden]), a[href], input:not(:disabled), [tabindex="0"]', root)
      .filter(el => el.getAttribute('aria-hidden') !== 'true' && el.getClientRects().length > 0);
  }
  function trapKey(event, container, onEscape) {
    if (event.key === 'Escape') { event.preventDefault(); onEscape(); return true; }
    if (event.key !== 'Tab') return false;
    const items = focusables(container);
    if (!items.length) { event.preventDefault(); return true; }
    const first = items[0], last = items[items.length - 1];
    if (event.shiftKey && (document.activeElement === first || !container.contains(document.activeElement))) { event.preventDefault(); last.focus(); }
    else if (!event.shiftKey && (document.activeElement === last || !container.contains(document.activeElement))) { event.preventDefault(); first.focus(); }
    return true;
  }
  function closeDrawer(restore = true) {
    if (!workspace.classList.contains('has-drawer')) return;
    workspace.classList.remove('has-drawer');
    inspector.setAttribute('aria-hidden','true');
    $$('.binder-row').forEach(row => row.setAttribute('data-selected','false'));
    const target = specimen.lastTrigger || $('#open-advisory');
    if (restore && target && target.isConnected) target.focus();
  }
  function openDrawer(mode, docId = null, trigger = document.activeElement) {
    if (specimen.activeOverlay) closeOverlay(false);
    if (trigger && trigger !== document.body) specimen.lastTrigger = trigger;
    specimen.drawerMode = mode;
    specimen.activeDoc = docId;
    inspector.classList.toggle('drawer-document', mode === 'document');
    inspector.classList.toggle('drawer-diff', mode === 'diff');
    $$('.binder-row').forEach(row => row.setAttribute('data-selected', String(mode === 'document' && row.dataset.doc === docId)));
    if (mode === 'document') {
      const doc = documents[docId];
      $('#inspector-kicker').textContent = doc.kicker;
      $('#inspector-title').textContent = doc.title;
      $('#inspector-sub').textContent = doc.subtitle;
      const statusChip = $('#doc-status-chip');
      statusChip.textContent = '';
      const statusDot = document.createElement('i');
      statusDot.setAttribute('class','dot');
      statusChip.append(statusDot, document.createTextNode(doc.status));
      $('#doc-preview-title').textContent = doc.title;
      $('#doc-preview-description').textContent = doc.preview;
      $('#doc-preview-scope').textContent = doc.scope;
      $('#doc-preview-source').textContent = 'Read-only observation';
      $('#doc-preview-revision').textContent = doc.revision;
      $('#doc-source').textContent = doc.source;
      $('#doc-checked').textContent = specimen.monitoring === 'stale' ? doc.checked.replace(/(\d+) minutes? ago/,(_,n) => `${Number(n) + 35} minutes ago`) : doc.checked;
      $('#doc-state').textContent = doc.state;
      $('#drawer-footnote').textContent = 'This draft is not a certification or independent attestation.';
      $('#drawer-primary-label').textContent = 'Inspect source references';
      $('#drawer-secondary').textContent = 'Close';
    } else {
      $('#inspector-kicker').textContent = 'SUGGESTED IMPROVEMENT / 01';
      $('#inspector-title').textContent = 'Review suggested change';
      $('#inspector-sub').textContent = 'A thoughtful fix, ready for a human decision.';
      $('#drawer-footnote').textContent = 'Reviewing this suggestion does not write code or authorize a release.';
      $('#drawer-primary-label').textContent = 'Review change';
      $('#drawer-secondary').textContent = 'Later';
    }
    workspace.classList.add('has-drawer');
    inspector.setAttribute('aria-hidden','false');
    if (trigger === null) inspector.focus(); else $('#close-drawer').focus();
  }
  function openOverlay(id, trigger = document.activeElement) {
    if (specimen.activeOverlay) closeOverlay(false);
    specimen.overlayReturn = trigger;
    specimen.activeOverlay = id;
    if (workspace.classList.contains('has-drawer')) inspector.setAttribute('aria-hidden','true');
    const el = $('#' + id);
    el.hidden = false;
    const first = focusables(el)[0];
    if (first) first.focus();
  }
  function closeOverlay(restore = true) {
    if (!specimen.activeOverlay) return;
    const id = specimen.activeOverlay;
    $('#' + id).hidden = true;
    specimen.activeOverlay = null;
    if (workspace.classList.contains('has-drawer')) inspector.setAttribute('aria-hidden','false');
    const target = specimen.overlayReturn;
    if (restore && target && target.isConnected) target.focus();
  }
  function renderMonitoring() {
    const title = $('#hero-title');
    const desc = $('#monitor-description');
    const dot = $('#monitor-dot');
    workspace.setAttribute('data-monitoring',specimen.monitoring);
    dot.classList.toggle('paused', specimen.monitoring === 'paused');
    dot.classList.toggle('stale', specimen.monitoring === 'stale');
    if (specimen.monitoring === 'active') { title.textContent = 'Monitoring is '; const span = document.createElement('span'); span.textContent = 'active.'; title.appendChild(span); desc.textContent = specimen.eco ? '12 repositories in scope · Checked 2 min ago · Eco CPU' : '12 repositories in scope · Checked 2 min ago'; $('#scope-last-check').textContent = '2 min ago'; }
    else if (specimen.monitoring === 'paused') { title.textContent = 'Monitoring is '; const span = document.createElement('span'); span.textContent = 'paused.'; title.appendChild(span); desc.textContent = 'New observations paused · Last successful check 2 min ago'; $('#scope-last-check').textContent = '2 min before pause'; }
    else { title.textContent = 'A scan needs '; const span = document.createElement('span'); span.textContent = 'attention.'; title.appendChild(span); desc.textContent = 'Last successful check 37 min ago · Source freshness is stale'; $('#scope-last-check').textContent = '37 min ago'; }
    $('#pause-toggle').textContent = specimen.monitoring === 'paused' ? 'Resume monitoring' : 'Pause monitoring';
    $('#cpu-description').textContent = specimen.eco ? 'Eco mode may reduce scan frequency. Your selected source scope is unchanged.' : 'Quiet monitoring. Local file access stays within your chosen scope.';
    toggleLabel('#eco-switch', specimen.eco);
    $$('.binder-row').forEach(row => {
      const meta = $('.doc-meta',row);
      if (!meta.dataset.original) meta.dataset.original = meta.textContent;
      meta.textContent = specimen.monitoring === 'stale'
        ? meta.dataset.original.replace(/(\d+)m ago/,(_,n) => `${Number(n) + 35}m ago`)
        : meta.dataset.original;
    });
  }
  function filterEvidence(query) {
    const clean = query.trim().toLocaleLowerCase();
    let shown = 0;
    $$('.binder-row').forEach(row => { const value = row.textContent.toLocaleLowerCase(); const match = !clean || value.includes(clean); row.hidden = !match; if (match) shown++; });
    $('#empty-search').hidden = shown !== 0;
  }
  $$('.binder-row').forEach(row => row.addEventListener('click', () => openDrawer('document', row.dataset.doc, row)));
  $('#open-advisory').addEventListener('click', event => openDrawer('diff', null, event.currentTarget));
  $('#close-drawer').addEventListener('click', () => closeDrawer());
  $('#drawer-scrim').addEventListener('click', () => closeDrawer());
  $('#drawer-secondary').addEventListener('click', () => closeDrawer());
  $('#drawer-primary').addEventListener('click', event => {
    if (specimen.drawerMode === 'diff') openOverlay('review-overlay', event.currentTarget);
    else showToast('Source references are illustrative; no repository is connected.');
  });
  $('#scope-trigger').addEventListener('click', event => openOverlay('scope-overlay', event.currentTarget));
  $('#display-options').addEventListener('click', event => openOverlay('display-overlay', event.currentTarget));
  $('#notifications').addEventListener('click', () => showToast('One advisory suggestion is awaiting your review.'));
  $('#see-binder').addEventListener('click', () => { closeDrawer(false); $('#search').focus(); showToast('Showing all five available binder artifacts.'); });
  $('#project-chooser').addEventListener('click', event => openOverlay('scope-overlay', event.currentTarget));
  $$('.nav-button').forEach(button => button.addEventListener('click', () => {
    const item = button.dataset.nav;
    $('#application').setAttribute('data-mobile-nav','false');
    $('#mobile-menu').setAttribute('aria-expanded','false');
    if (item === 'Home') { closeDrawer(false); window.location.hash = 'home'; showToast('Organizer Home is selected.'); }
    else if (item === 'Evidence') { closeDrawer(false); $('#search').focus(); showToast('Browse the five evidence artifacts in your Audit Binder.'); }
    else if (item === 'Projects') openOverlay('scope-overlay',button);
    else if (item === 'Settings') openOverlay('display-overlay',button);
    else if (item === 'Activity') showToast('Activity history is a separate surface; this specimen covers Home.');
    else showToast('Controls Studio is a separate surface; this specimen covers Home.');
  }));
  $('#eco-switch').addEventListener('click', () => { specimen.eco = !specimen.eco; renderMonitoring(); showToast(specimen.eco ? 'Eco CPU mode: less frequent scanning may apply.' : 'Standard CPU mode restored.'); });
  $$('.scene-choice').forEach(button => button.addEventListener('click', () => {
    specimen.scene = button.dataset.sceneChoice;
    document.body.setAttribute('data-scene',specimen.scene);
    $$('.scene-choice').forEach(item => item.setAttribute('aria-checked',String(item === button)));
  }));
  $('#seamless-switch').addEventListener('click', () => { specimen.seamless = !specimen.seamless; document.body.setAttribute('data-seamless',String(specimen.seamless)); toggleLabel('#seamless-switch',specimen.seamless); });
  $('#opaque-switch').addEventListener('click', () => { specimen.opaque = !specimen.opaque; document.body.setAttribute('data-opaque',String(specimen.opaque)); toggleLabel('#opaque-switch',specimen.opaque); });
  $('#motion-switch').addEventListener('click', () => { specimen.reducedMotion = !specimen.reducedMotion; document.body.setAttribute('data-reduced-motion',String(specimen.reducedMotion)); toggleLabel('#motion-switch',specimen.reducedMotion); });
  $('#pause-toggle').addEventListener('click', () => { specimen.monitoring = specimen.monitoring === 'paused' ? 'active' : 'paused'; renderMonitoring(); closeOverlay(); showToast(specimen.monitoring === 'paused' ? 'Monitoring paused. Historical evidence remains visible.' : 'Monitoring resumed in this design specimen.'); });
  $('#simulate-stale').addEventListener('click', () => { specimen.monitoring = 'stale'; renderMonitoring(); closeOverlay(); showToast('Last successful observation set to 37 minutes ago.'); });
  $('#acknowledge').addEventListener('click', () => { closeOverlay(); showToast('Proposal acknowledged in this session. No code or release was changed.'); });
  $$('[data-close-overlay]').forEach(button => button.addEventListener('click', () => closeOverlay()));
  overlayIds.forEach(id => $('#' + id).addEventListener('pointerdown', event => { if (event.target === event.currentTarget) closeOverlay(); }));
  $('#search').addEventListener('input', event => { closeDrawer(false); filterEvidence(event.target.value); });
  document.addEventListener('keydown', event => {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') { event.preventDefault(); closeDrawer(false); if (specimen.activeOverlay) closeOverlay(false); $('#search').focus(); $('#search').select(); return; }
    if (specimen.activeOverlay) { trapKey(event, $('#' + specimen.activeOverlay), () => closeOverlay()); return; }
    if (workspace.classList.contains('has-drawer')) { trapKey(event, inspector, () => closeDrawer()); return; }
    if (event.key === 'Escape') { $('#application').setAttribute('data-mobile-nav','false'); $('#mobile-menu').setAttribute('aria-expanded','false'); if (document.activeElement === $('#search')) { $('#search').value = ''; filterEvidence(''); $('#search').blur(); } }
  });
  $('#mobile-menu').addEventListener('click', () => { const open = $('#application').getAttribute('data-mobile-nav') !== 'true'; $('#application').setAttribute('data-mobile-nav',String(open)); $('#mobile-menu').setAttribute('aria-expanded',String(open)); });
  renderMonitoring();
})();
