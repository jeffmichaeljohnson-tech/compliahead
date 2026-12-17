'use strict';
(() => {
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const RELEASE_KINDS = Object.freeze(['evaluating','blocked','ready_for_review','authorizing','authorized','executing','execution_failed','executed','receipt_issued']);
  const RELEASE_COPY = Object.freeze({
    evaluating:'Evaluating the current artifact and policy snapshot.',
    blocked:'A condition prevents safe review or execution.',
    ready_for_review:'Ready for human review; no authorization performed.',
    authorizing:'Awaiting a bound OS assertion and paired-device confirmation.',
    authorized:'Authorization accepted in this simulated workflow.',
    executing:'Simulated release execution in progress.',
    execution_failed:'Simulated execution failed; no receipt was issued.',
    executed:'Simulated execution recorded; receipt pending.',
    receipt_issued:'Illustrative local receipt issued; conformity not claimed.'
  });
  const EVIDENCE = Object.freeze({
    ropa:{title:'GDPR Record of Processing',kicker:'GDPR / ROPA',subtitle:'Selected processing activities with linked sources.',description:'A processing-activities draft assembled from selected records. Confirm accuracy, scope, and lawful basis before relying on it.',scope:'Atlas / customer data',source:'atlas-api / schema inventory',revision:'Draft / 04'},
    sbom:{title:'AI Software Bill of Materials',kicker:'SPDX 3.0 / AI-SBOM',subtitle:'Selected-release software and AI component references.',description:'A structured component inventory derived from declared assets and available manifests. Coverage is limited to connected observations.',scope:'Atlas / production',source:'atlas-api / manifest',revision:'Draft / 11'},
    soa:{title:'AI Management Statement',kicker:'ISO/IEC 42001 / SOA',subtitle:'Control applicability and evidence references.',description:'A draft Statement of Applicability with source links. It does not establish certification or control effectiveness.',scope:'Selected projects',source:'controls / mappings',revision:'Draft / 06'},
    annex:{title:'EU AI Act Technical File',kicker:'EU AI ACT / ANNEX IV',subtitle:'Technical documentation with open applicability review.',description:'A working technical file. This specimen does not decide whether Annex IV requirements legally bind the project.',scope:'Applicability under review',source:'atlas-ai / model card',revision:'Draft / 03'},
    oscal:{title:'Machine-Readable Controls',kicker:'NIST / OSCAL',subtitle:'Structured baseline and evidence mappings.',description:'Inspectable machine-readable control references. A mapping is not verification of a control operating effectively.',scope:'Atlas / baseline',source:'controls / oscal catalog',revision:'Draft / 08'}
  });
  const createReleaseSnapshot = () => ({
    identity:{
      environment:'Production', project:'Atlas', release:'v23',
      artifactDigest:'sha256:6e4b9c2de872f20a9b85e47db8344a60',
      policyDigest:'sha256:ae91f05ac6d717d75a4ce1ed900862bb',
      policyRevision:'policy-12'
    },
    revision:7,
    releaseState:{type:'ready_for_review',expectedRevision:7,reviewRequired:true},
    monitoring:'active',scanAgeMinutes:2,repositoryPermission:'granted',eco:false,
    failure:null,history:[{state:'ready_for_review',revision:7}]
  });
  let snapshot = createReleaseSnapshot();
  const ui = {
    popoverOpen:true,layout:'compact',activeModal:null,modalReturn:null,
    inspectorOpen:false,inspectorReturn:null,inspectorMode:'diff',inspectorEvidence:'ropa',
    ceremonyMode:'release',ceremonyBinding:null,passkeySimulated:false,receiptEnvelope:null,
    receiptFace:'front',onboardPhase:0,beliefs:false,
    studioTab:'binder',previewMode:'diff',activeCommand:0,toastTimer:null
  };
  function state(type, details = {}) {
    if (!RELEASE_KINDS.includes(type)) throw new Error('Unknown release state');
    let variant;
    switch (type) {
      case 'evaluating': variant={type,expectedRevision:snapshot.revision,scanPending:true};break;
      case 'blocked': variant={type,expectedRevision:snapshot.revision,code:details.code || snapshot.failure || 'REVIEW_BLOCKED'};break;
      case 'ready_for_review': variant={type,expectedRevision:snapshot.revision,reviewRequired:true};break;
      case 'authorizing': variant={type,expectedRevision:snapshot.revision,challenge:'STEP_UP_CHALLENGE'};break;
      case 'authorized': variant={type,expectedRevision:snapshot.revision,assurance:'SPECIMEN_ONLY'};break;
      case 'executing': variant={type,expectedRevision:snapshot.revision,job:'specimen-execution'};break;
      case 'execution_failed': variant={type,expectedRevision:snapshot.revision,code:details.code || 'EXECUTION_FAILURE'};break;
      case 'executed': variant={type,expectedRevision:snapshot.revision,result:'SPECIMEN_SUCCESS'};break;
      case 'receipt_issued': variant={type,expectedRevision:snapshot.revision,receiptId:'local-specimen-atlas-v23-r'+snapshot.revision};break;
    }
    snapshot.releaseState=variant;
    snapshot.history.push({state:type,revision:snapshot.revision});
    render();
  }
  function guardReason() {
    if (snapshot.repositoryPermission!=='granted') return 'REPO_PERMISSION_REVOKED';
    if (snapshot.monitoring==='paused') return 'MONITORING_PAUSED';
    if (snapshot.monitoring==='stale' || snapshot.scanAgeMinutes>30) return 'SCAN_STALE';
    return null;
  }
  function ensureReady() {
    const code=guardReason();
    if (code) {snapshot.failure=code;state('blocked',{code});return false;}
    return true;
  }
  function showToast(message) {
    const toast=$('#toast');toast.textContent=message;toast.classList.add('visible');
    if (ui.toastTimer) clearTimeout(ui.toastTimer);
    ui.toastTimer=setTimeout(()=>toast.classList.remove('visible'),3300);
  }
  function focusable(container) {
    return $$('button:not([disabled]):not([tabindex="-1"]),input:not([disabled]):not([tabindex="-1"]),[href]:not([tabindex="-1"]),[tabindex="0"]',container)
      .filter(element=>!element.hidden && !element.closest('[aria-hidden="true"],[hidden]') && element.getClientRects().length && element.getAttribute('aria-hidden')!=='true');
  }
  function trapTab(event, container) {
    const items=focusable(container);
    if (!items.length) return;
    const first=items[0],last=items[items.length-1];
    if (event.shiftKey && (document.activeElement===first || !container.contains(document.activeElement))) {event.preventDefault();last.focus();}
    else if (!event.shiftKey && (document.activeElement===last || !container.contains(document.activeElement))) {event.preventDefault();first.focus();}
  }
  function monitoringView() {
    if (snapshot.repositoryPermission==='revoked') return {status:'blocked',title:'Permission revoked',meta:'0 connected repos · Action required'};
    if (snapshot.monitoring==='paused') return {status:'paused',title:'Monitoring paused',meta:'Historical binder remains available'};
    if (snapshot.monitoring==='stale') return {status:'stale',title:'Monitoring stale',meta:'12 repos · Last check 37m ago'};
    return {status:'active',title:'Monitoring active',meta:'12 repos · '+snapshot.scanAgeMinutes+'m ago · Read-only'};
  }
  function gateLabel(type) {
    return ({
      evaluating:'Gate Evaluating',blocked:'Release Gate Blocked',
      ready_for_review:'Release Gate Ready',authorizing:'Awaiting Step-Up',
      authorized:'Authorized (specimen)',executing:'Executing (specimen)',
      execution_failed:'Execution Failed',executed:'Executed (specimen)',
      receipt_issued:'Receipt Issued (specimen)'
    })[type];
  }
  function render() {
    const mon=monitoringView(),kind=snapshot.releaseState.type;
    $('#menu-dot').dataset.status=mon.status;
    $('#popover-dot').dataset.status=mon.status;
    $('#island-dot').dataset.status=mon.status;
    $('#menu-pill-label').textContent=mon.status==='active' ? (kind==='ready_for_review'?'1 Gate':'Active') : (mon.status==='blocked'?'Blocked':mon.status==='stale'?'Stale':'Paused');
    $('#guardian-kicker').textContent='GUARDIAN / '+mon.status.toUpperCase();
    $('#guardian-title').textContent=mon.title;
    $('#guardian-meta').textContent=mon.meta;
    $('#telemetry-sources').textContent=String(snapshot.repositoryPermission==='granted'?12:0);
    $('#gate-strip-status').textContent=gateLabel(kind);
    $('#gate-strip-meta').textContent=kind==='blocked'?(snapshot.failure || 'Review blocked'):'Atlas v23 · Production';
    $('#island-status-label').textContent='CompliAhead · '+mon.title;
    $('#island-status-meta').textContent=mon.meta;
    $('#island-gate-pill').textContent=kind;
    $('#state-explanation').textContent=RELEASE_COPY[kind]+(snapshot.failure?' · '+snapshot.failure:'');
    $('#scope-repos').textContent=snapshot.repositoryPermission==='granted'?'12 selected':'0 authorized';
    $('#scope-permission').textContent=snapshot.repositoryPermission==='granted'?'Read-only / granted':'Revoked';
    $('#scope-scan').textContent=String(snapshot.scanAgeMinutes)+' min ago';
    $('#eco-toggle').setAttribute('aria-pressed',String(snapshot.eco));
    $('#eco-toggle').setAttribute('title',snapshot.eco?'Eco CPU enabled':'Eco CPU disabled');
    $$('#release-state-controls button').forEach(button=>button.setAttribute('aria-pressed',String(button.dataset.releaseState===kind)));
    $('#control-popover').hidden=ui.layout==='islands'||!ui.popoverOpen;
    $('#islands-mode').hidden=ui.layout!=='islands';
    $('#menu-pill').setAttribute('aria-expanded',String(ui.layout==='compact'&&ui.popoverOpen));
    document.body.dataset.layout=ui.layout;
    renderCeremonyBinding();
  }
  function bindingUnchanged() {
    const bound=ui.ceremonyBinding,identity=snapshot.identity;
    return !!bound && bound.expectedRevision===snapshot.revision &&
      bound.artifactDigest===identity.artifactDigest &&
      bound.policyDigest===identity.policyDigest &&
      bound.policyRevision===identity.policyRevision;
  }
  function renderCeremonyBinding() {
    const b=ui.ceremonyBinding,identity=snapshot.identity;
    $('#ceremony-revision').textContent=String(b?b.expectedRevision:snapshot.revision);
    $('#ceremony-artifact').textContent=(b?b.artifactDigest:identity.artifactDigest).slice(0,26)+'…';
    $('#ceremony-policy').textContent=(b?b.policyDigest:identity.policyDigest).slice(0,26)+'…';
    $('#ceremony-policy-revision').textContent=b?b.policyRevision:identity.policyRevision;
  }
  function restoreFocus(element) {
    const candidate=element&&element.isConnected&&element.getClientRects().length?element:$('#menu-pill');
    candidate.focus();
  }
  function closeInspector(restore=true) {
    if (!ui.inspectorOpen) return;
    ui.inspectorOpen=false;$('#evidence-inspector').hidden=true;
    if (restore) restoreFocus(ui.inspectorReturn);
  }
  function openInspector(mode, id='ropa', source=document.activeElement) {
    closeModal(false);
    ui.inspectorReturn=source;
    ui.inspectorMode=mode;ui.inspectorEvidence=id;
    ui.inspectorOpen=true;
    const doc=EVIDENCE[id]||EVIDENCE.ropa;
    $('#inspector-diff').hidden=mode!=='diff';
    $('#inspector-document').hidden=mode==='diff';
    $('#inspector-kicker').textContent=mode==='diff'?'BOUNDED SUGGESTION':doc.kicker;
    $('#inspector-title').textContent=mode==='diff'?'Review suggested change':doc.title;
    $('#inspector-subtitle').textContent=mode==='diff'?'A proposal for your decision; no files have been changed.':doc.subtitle;
    $('#inspector-review-label').textContent=mode==='diff'?'Review boundary':'Inspect scope';
    $('#document-title').textContent=doc.title;$('#document-description').textContent=doc.description;
    $('#document-scope').textContent=doc.scope;$('#document-source').textContent=doc.source;$('#document-revision').textContent=doc.revision;
    $('#inspector-footnote').textContent='Artifact availability and local hashes do not establish legal conformity or certification.';
    $('#evidence-inspector').hidden=false;
    $('#close-inspector').focus();
  }
  function closeModal(restore=true) {
    if (!ui.activeModal) return;
    const old=ui.activeModal,returnTo=ui.modalReturn;
    $('#'+old).hidden=true;
    ui.activeModal=null;ui.modalReturn=null;
    document.body.dataset.sheetOpen='false';
    if (old==='ceremony-layer' && ui.ceremonyMode==='release' && snapshot.releaseState.type==='authorizing') {
      if (ensureReady()) state('ready_for_review');
    }
    if (restore) restoreFocus(returnTo);
  }
  function openModal(id,source=document.activeElement) {
    if (ui.activeModal) closeModal(false);
    if (ui.inspectorOpen) closeInspector(false);
    ui.activeModal=id;ui.modalReturn=source;
    document.body.dataset.sheetOpen='true';
    $('#'+id).hidden=false;
    if (id==='spotlight-layer') {$('#command-input').value='';updateCommandList();$('#command-input').focus();}
    else if(id==='utility-layer') $('#close-utility').focus();
    else $('#close-ceremony').focus();
  }
  function setLayout(layout) {
    if (layout!=='compact'&&layout!=='islands') return;
    closeModal(false);closeInspector(false);
    ui.layout=layout;ui.popoverOpen=true;
    render();
    restoreFocus(layout==='islands'?$('#collapse-islands'):$('#menu-pill'));
    showToast(layout==='islands'?'Floating Islands expanded.':'Returned to quiet menu-bar layer.');
  }
  function togglePopover() {
    if (ui.layout==='islands') {setLayout('compact');return;}
    if (ui.activeModal) closeModal(false);
    if (ui.inspectorOpen) closeInspector(false);
    ui.popoverOpen=!ui.popoverOpen;render();
    if (ui.popoverOpen) $('#control-popover').focus(); else $('#menu-pill').focus();
  }
  function showUtility(mode,source=document.activeElement) {
    $('#materials-content').hidden=mode!=='materials';$('#scope-content').hidden=mode!=='scope';
    $('#utility-kicker').textContent=mode==='scope'?'OBSERVATION BOUNDARY':'DISPLAY MATERIALS';
    $('.utility-sheet').setAttribute('aria-labelledby',mode==='scope'?'scope-title':'utility-title');
    if(mode==='scope') $('#utility-title').textContent='Monitoring scope';
    else $('#utility-title').textContent='Connected to your space';
    openModal('utility-layer',source);
  }
  function shuffleCandidates() {
    const arr=[42,51,18];
    for(let i=arr.length-1;i>0;i--){const j=Math.floor(Math.random()*(i+1));const t=arr[i];arr[i]=arr[j];arr[j]=t;}
    $$('#watch-card [data-number]').forEach((button,index)=>{button.dataset.number=String(arr[index]);button.textContent=String(arr[index]);});
  }
  function openCeremony(mode,source=document.activeElement) {
    ui.ceremonyMode=mode;
    $('#ceremony-cluster').dataset.ceremony=mode;
    $('#ceremony-sheet').setAttribute('aria-labelledby',mode==='release'?'ceremony-title':'onboard-title');
    $('#release-view').hidden=mode!=='release';
    $('#receipt-view').hidden=true;$('#onboard-view').hidden=mode!=='onboarding';
    $('#watch-card').hidden=mode==='onboarding';
    if(mode==='release'){
      ui.passkeySimulated=false;ui.receiptFace='front';
      ui.ceremonyBinding={
        expectedRevision:snapshot.revision,artifactDigest:snapshot.identity.artifactDigest,
        policyDigest:snapshot.identity.policyDigest,policyRevision:snapshot.identity.policyRevision
      };
      $('#simulate-passkey').disabled=false;
      $('#ceremony-message').className='ceremony-message';
      $('#ceremony-message').textContent='First simulate the OS assertion, then confirm the matching number on the companion.';
      shuffleCandidates();
      if(snapshot.releaseState.type==='receipt_issued') showReceipt();
      else if(snapshot.releaseState.type==='ready_for_review' && ensureReady()) state('authorizing');
      else {
        $('#simulate-passkey').disabled=true;
        $('#ceremony-message').classList.add('error');
        $('#ceremony-message').textContent='Gate not ready: '+gateLabel(snapshot.releaseState.type)+'. Use the state controls or reset scenario.';
      }
    } else {
      ui.onboardPhase=0;renderOnboarding();
    }
    openModal('ceremony-layer',source);
  }
  function rejectAuthorization(code) {
    snapshot.failure=code;state('blocked',{code});
    $('#ceremony-message').textContent=code==='CONFIRM_CODE_MISMATCH'?'The paired number did not match. No release authorization occurred.': 'The artifact or policy changed mid-review. Reopen a fresh bound challenge.';
    $('#ceremony-message').className='ceremony-message error';
    $('#simulate-passkey').disabled=true;
    showToast(code+' · authorization rejected');
  }
  function confirmWearableNumber(value) {
    if(ui.activeModal!=='ceremony-layer'||ui.ceremonyMode!=='release'||!$('#receipt-view').hidden) return;
    if (!bindingUnchanged()) {rejectAuthorization('ARTIFACT_OR_POLICY_CHANGED');return;}
    if(snapshot.releaseState.type!=='authorizing') {showToast('A ready release gate is required.');return;}
    if(!ui.passkeySimulated) {$('#ceremony-message').textContent='OS passkey verification is required before number matching.';return;}
    if(value!==42) {rejectAuthorization('CONFIRM_CODE_MISMATCH');return;}
    if(!ensureReady()) {rejectAuthorization(snapshot.failure||'REVIEW_BLOCKED');return;}
    snapshot.failure=null;
    state('authorized');state('executing');state('executed');state('receipt_issued');
    showReceipt();
  }
  function makeReceiptEnvelope() {
    return {
      schema:'compliAhead.localReceipt.v5',receiptId:snapshot.releaseState.receiptId,
      releaseIdentity:{...snapshot.identity},expectedRevision:ui.ceremonyBinding.expectedRevision,
      result:'SPECIMEN_EXECUTED',verification:{
        localHash:'ILLUSTRATIVE',tamperEvidentLocalLog:'ILLUSTRATIVE',
        signature:'NOT_SIGNED_SPECIMEN_PLACEHOLDER',timestamp:'NOT_INDEPENDENTLY_VERIFIED',
        chain:'NOT_INDEPENDENTLY_VERIFIED',conformity:'NOT_CLAIMED'
      },
      notice:'This offline specimen did not sign, execute, or independently verify a production release.'
    };
  }
  function showReceipt() {
    $('#release-view').hidden=true;$('#onboard-view').hidden=true;$('#receipt-view').hidden=false;$('#watch-card').hidden=true;
    $('#ceremony-sheet').setAttribute('aria-labelledby','receipt-heading');
    ui.receiptEnvelope=makeReceiptEnvelope();
    $('#receipt-commit').textContent='Commit '+snapshot.identity.artifactDigest.slice(7,15);
    $('#receipt-json').textContent=JSON.stringify(ui.receiptEnvelope,null,2);
    setReceiptFace('front');
  }
  function setReceiptFace(face) {
    ui.receiptFace=face;
    $('#receipt-card').dataset.face=face;
    $('#receipt-front').setAttribute('aria-hidden',String(face!=='front'));
    $('#receipt-back').setAttribute('aria-hidden',String(face!=='back'));
    $('#flip-receipt').textContent=face==='front'?'View proof details':'Back to receipt';
    $('#copy-json').disabled=face!=='back';
  }
  function renderOnboarding() {
    $$('[data-phase]').forEach(button=>{
      if(Number(button.dataset.phase)===ui.onboardPhase)button.setAttribute('aria-current','step');
      else button.removeAttribute('aria-current');
    });
    $$('[data-onboard-panel]').forEach(panel=>{panel.hidden=Number(panel.dataset.onboardPanel)!==ui.onboardPhase;});
    $('#onboard-back').disabled=ui.onboardPhase===0;
    $('#onboard-next-label').textContent=ui.onboardPhase===2?'See your back office':'Continue';
    $('#beliefs-toggle').setAttribute('aria-checked',String(ui.beliefs));
    $('#beliefs-details').hidden=!ui.beliefs;
  }
  function setStudioTab(tab,focus=false) {
    if(!['binder','brand','auditor'].includes(tab))return;
    ui.studioTab=tab;
    $$('[data-studio-tab]').forEach(button=>{
      const active=button.dataset.studioTab===tab;
      button.setAttribute('aria-selected',String(active));button.tabIndex=active?0:-1;
      if(active&&focus)button.focus();
    });
    ['binder','brand','auditor'].forEach(id=>{$('#studio-'+id).hidden=id!==tab;});
  }
  function setPreview(mode) {
    ui.previewMode=mode;
    $('#island-diff-preview').hidden=mode!=='diff';
    $('#island-artifact-preview').hidden=mode!=='artifact';
    $$('[data-preview]').forEach(button=>button.setAttribute('aria-pressed',String(button.dataset.preview===mode)));
  }
  function invalidateCeremonyIfNeeded() {
    if(ui.activeModal==='ceremony-layer'&&ui.ceremonyMode==='release'&&!bindingUnchanged()&&$('#receipt-view').hidden) rejectAuthorization('ARTIFACT_OR_POLICY_CHANGED');
  }
  function applyAdversary(action) {
    switch(action) {
      case 'mutate':{
        snapshot.revision+=1;
        snapshot.identity.artifactDigest='sha256:'+String(snapshot.revision).padStart(2,'0')+'ac472dc89e06b35fd0bc3a3f1e0e4';
        snapshot.failure='ARTIFACT_OR_POLICY_CHANGED';
        state('blocked',{code:snapshot.failure});invalidateCeremonyIfNeeded();
        showToast('Commit digest changed; bound review invalidated.');break;
      }
      case 'stale':snapshot.scanAgeMinutes=37;snapshot.monitoring='stale';snapshot.failure='SCAN_STALE';state('blocked',{code:snapshot.failure});showToast('Monitoring is stale: 37 minutes.');break;
      case 'pause':{
        const paused=snapshot.monitoring!=='paused';snapshot.monitoring=paused?'paused':'active';
        if(paused){snapshot.failure='MONITORING_PAUSED';state('blocked',{code:snapshot.failure});}
        else if(!guardReason()){snapshot.failure=null;state('ready_for_review');}
        else render();
        showToast(paused?'Monitoring paused; historical artifacts retained.':'Monitoring resumed in this specimen.');break;
      }
      case 'revoke':snapshot.repositoryPermission='revoked';snapshot.failure='REPO_PERMISSION_REVOKED';state('blocked',{code:snapshot.failure});showToast('Repository permission revoked; release blocked.');break;
      case 'eco':snapshot.eco=!snapshot.eco;render();showToast(snapshot.eco?'Eco CPU enabled; observation frequency may decrease.':'Standard CPU mode restored.');break;
      case 'reset':snapshot=createReleaseSnapshot();ui.passkeySimulated=false;render();showToast('Illustrative release scenario reset.');break;
    }
  }
  function updateCommandList() {
    const q=$('#command-input').value.trim().toLowerCase();
    const items=$$('.command-item');
    items.forEach(item=>{item.hidden=!!q && !(item.dataset.search+' '+item.textContent).toLowerCase().includes(q);});
    const visible=items.filter(item=>!item.hidden);
    ui.activeCommand=0;
    items.forEach(item=>item.dataset.active=String(item===visible[0]));
    $('#command-list').setAttribute('aria-label',visible.length+' matching commands');
  }
  function moveCommand(direction) {
    const visible=$$('.command-item').filter(item=>!item.hidden);
    if(!visible.length)return;
    const current=visible.findIndex(item=>item.dataset.active==='true');
    ui.activeCommand=(current+direction+visible.length)%visible.length;
    $$('.command-item').forEach(item=>item.dataset.active=String(item===visible[ui.activeCommand]));
    visible[ui.activeCommand].scrollIntoView({block:'nearest'});
  }
  function runCommand(command) {
    const returnTo=ui.modalReturn || $('#menu-pill');
    closeModal(false);
    if(command==='gate') openCeremony('release',returnTo);
    else if(command==='onboarding') openCeremony('onboarding',returnTo);
    else if(command==='scope') showUtility('scope',returnTo);
    else if(command==='brand'){setLayout('islands');setStudioTab('brand');$('#brand-input').focus();}
    else if(command==='auditor'){setLayout('islands');setStudioTab('auditor');}
    else if(command==='islands')setLayout('islands');
    else if(command==='compact')setLayout('compact');
    else if(command==='diff')openInspector('diff','ropa',returnTo);
    else if(EVIDENCE[command])openInspector('document',command,returnTo);
  }
  function handleGlobalKeys(event) {
    if ((event.metaKey||event.ctrlKey)&&event.key.toLowerCase()==='k') {
      event.preventDefault();
      if(ui.activeModal==='spotlight-layer')closeModal();
      else openModal('spotlight-layer',document.activeElement);
      return;
    }
    if(event.altKey&&event.code==='Space'){event.preventDefault();togglePopover();return;}
    if(event.key==='Escape'){
      if(ui.activeModal){event.preventDefault();closeModal();return;}
      if(ui.inspectorOpen){event.preventDefault();closeInspector();return;}
      if(ui.layout==='compact'&&ui.popoverOpen){event.preventDefault();ui.popoverOpen=false;render();$('#menu-pill').focus();}
      return;
    }
    if(ui.activeModal==='spotlight-layer'&&['ArrowDown','ArrowUp','Enter'].includes(event.key)){
      event.preventDefault();
      if(event.key==='ArrowDown')moveCommand(1);
      else if(event.key==='ArrowUp')moveCommand(-1);
      else {
        const command=$$('.command-item').find(item=>!item.hidden&&item.dataset.active==='true');
        if(command)runCommand(command.dataset.command);
      }
      return;
    }
    if(event.key==='Tab'){
      if(ui.activeModal)trapTab(event,$('#'+ui.activeModal));
      else if(ui.inspectorOpen)trapTab(event,$('#evidence-inspector'));
    }
  }
  function downloadSpecimenZip() {
    const encoder=new TextEncoder();
    const artifacts=Object.entries(EVIDENCE).map(([key,value])=>({
      name:key+'.json',data:encoder.encode(JSON.stringify({illustrative:true,...value,conformity:'NOT_CLAIMED'},null,2))
    }));
    artifacts.unshift({name:'README.txt',data:encoder.encode('CompliAhead V5 illustrative export\nNo live source data, conformity determination, or signed release evidence.\n')});
    const all=[],central=[];let offset=0;
    const u16=(view,at,value)=>view.setUint16(at,value,true);
    const u32=(view,at,value)=>view.setUint32(at,value>>>0,true);
    const crc32=(bytes)=>{let c=0xffffffff;for(const byte of bytes){c^=byte;for(let i=0;i<8;i++)c=(c&1)?(c>>>1)^0xedb88320:c>>>1;}return (c^0xffffffff)>>>0;};
    for(const file of artifacts){
      const name=encoder.encode(file.name),crc=crc32(file.data);
      const local=new Uint8Array(30+name.length),lv=new DataView(local.buffer);
      u32(lv,0,0x04034b50);u16(lv,4,20);u16(lv,8,0);u32(lv,14,crc);u32(lv,18,file.data.length);u32(lv,22,file.data.length);u16(lv,26,name.length);local.set(name,30);
      all.push(local,file.data);
      const entry=new Uint8Array(46+name.length),cv=new DataView(entry.buffer);
      u32(cv,0,0x02014b50);u16(cv,4,20);u16(cv,6,20);u32(cv,16,crc);u32(cv,20,file.data.length);u32(cv,24,file.data.length);u16(cv,28,name.length);u32(cv,42,offset);entry.set(name,46);
      central.push(entry);offset+=local.length+file.data.length;
    }
    const centralBytes=central.reduce((n,e)=>n+e.length,0);
    const end=new Uint8Array(22),ev=new DataView(end.buffer);
    u32(ev,0,0x06054b50);u16(ev,8,artifacts.length);u16(ev,10,artifacts.length);u32(ev,12,centralBytes);u32(ev,16,offset);
    const blob=new Blob([...all,...central,end],{type:'application/zip'});
    const anchor=document.createElement('a');const objectUrl=URL.createObjectURL(blob);
    anchor.href=objectUrl;anchor.download='CompliAhead_Illustrative_Audit_Binder.zip';
    document.body.append(anchor);anchor.click();anchor.remove();
    setTimeout(()=>URL.revokeObjectURL(objectUrl),5000);
    showToast('Illustrative ZIP exported. No live compliance evidence included.');
  }
  $('#menu-pill').addEventListener('click',togglePopover);
  $('#open-scope').addEventListener('click',event=>showUtility('scope',event.currentTarget));
  $('#island-scope').addEventListener('click',event=>showUtility('scope',event.currentTarget));
  $('#open-materials').addEventListener('click',event=>showUtility('materials',event.currentTarget));
  $('#eco-toggle').addEventListener('click',()=>applyAdversary('eco'));
  $('#export-zip').addEventListener('click',downloadSpecimenZip);
  $$('.binder-entry').forEach(button=>button.addEventListener('click',event=>{
    const id=button.dataset.evidence;
    const doc=EVIDENCE[id]||EVIDENCE.ropa;
    $('#island-artifact-title').textContent=doc.title;
    $('#island-artifact-description').textContent=doc.description;
    if(ui.layout==='islands'){
      setPreview('artifact');
      showToast('Previewing '+doc.title+' in island reading well.');
      return;
    }
    openInspector('document',id,event.currentTarget);
  }));
  $('#inspect-diff').addEventListener('click',event=>openInspector('diff','ropa',event.currentTarget));
  $('#island-inspect-diff').addEventListener('click',()=>{
    if(ui.layout==='islands'){setPreview('diff');showToast('Showing bounded diff in island reading well.');return;}
    openInspector('diff','ropa',$('#island-inspect-diff'));
  });
  $('#authorize-release').addEventListener('click',event=>openCeremony('release',event.currentTarget));
  $('#island-authorize').addEventListener('click',event=>openCeremony('release',event.currentTarget));
  $('#open-setup').addEventListener('click',event=>openCeremony('onboarding',event.currentTarget));
  $('#expand-islands').addEventListener('click',()=>setLayout('islands'));
  $('#collapse-islands').addEventListener('click',()=>setLayout('compact'));
  $('#open-command').addEventListener('click',event=>openModal('spotlight-layer',event.currentTarget));
  $('#island-command').addEventListener('click',event=>openModal('spotlight-layer',event.currentTarget));
  $('#close-inspector').addEventListener('click',()=>closeInspector());
  $('#inspector-review').addEventListener('click',event=>{
    if(ui.inspectorMode==='diff')openCeremony('release',event.currentTarget);
    else showUtility('scope',event.currentTarget);
  });
  $('#command-input').addEventListener('input',updateCommandList);
  $$('.command-item').forEach(button=>button.addEventListener('click',()=>runCommand(button.dataset.command)));
  $('#close-utility').addEventListener('click',()=>closeModal());
  $('#utility-done').addEventListener('click',()=>closeModal());
  $('#close-ceremony').addEventListener('click',()=>closeModal());
  $$('.material-choice').forEach(button=>button.addEventListener('click',()=>{
    document.body.dataset.scene=button.dataset.sceneChoice;
    $$('.material-choice').forEach(item=>item.setAttribute('aria-checked',String(item===button)));
  }));
  $$('.material-choice').forEach(button=>button.addEventListener('keydown',event=>{
    if(!['ArrowLeft','ArrowRight','ArrowUp','ArrowDown'].includes(event.key))return;
    event.preventDefault();
    const choices=$$('.material-choice'),shift=['ArrowRight','ArrowDown'].includes(event.key)?1:-1;
    const next=choices[(choices.indexOf(button)+shift+choices.length)%choices.length];next.focus();next.click();
  }));
  $('#opaque-toggle').addEventListener('click',()=>{
    const active=document.body.dataset.opaque!=='true';document.body.dataset.opaque=String(active);
    $('#opaque-toggle').setAttribute('aria-checked',String(active));
  });
  $('#motion-toggle').addEventListener('click',()=>{
    const active=document.body.dataset.reducedMotion!=='true';document.body.dataset.reducedMotion=String(active);
    $('#motion-toggle').setAttribute('aria-checked',String(active));
  });
  $$('[data-adversary]').forEach(button=>button.addEventListener('click',()=>applyAdversary(button.dataset.adversary)));
  $$('[data-release-state]').forEach(button=>button.addEventListener('click',()=>{
    const kind=button.dataset.releaseState;
    if(kind==='ready_for_review'&&!ensureReady()){showToast('Conditions must be restored before review.');return;}
    snapshot.failure=kind==='blocked'?'STATE_CONTROLLER_BLOCK':null;
    state(kind,{code:snapshot.failure});
    showToast('ReleaseSnapshot state: '+kind);
  }));
  $('#simulate-passkey').addEventListener('click',()=>{
    if(!bindingUnchanged()){rejectAuthorization('ARTIFACT_OR_POLICY_CHANGED');return;}
    if(snapshot.releaseState.type!=='authorizing'){showToast('Release gate not authorizing.');return;}
    ui.passkeySimulated=true;$('#simulate-passkey').disabled=true;
    $('#ceremony-message').className='ceremony-message success';
    $('#ceremony-message').textContent='OS assertion recorded in specimen. Select matching code 42 on the paired-device miniature.';
  });
  $('#mutate-during-ceremony').addEventListener('click',()=>applyAdversary('mutate'));
  $('#cameraless-toggle').addEventListener('click',()=>{
    const panel=$('#cameraless-panel');
    panel.hidden=!panel.hidden;
    $('#cameraless-toggle').setAttribute('aria-expanded',String(!panel.hidden));
  });
  $$('#watch-card [data-number]').forEach(button=>button.addEventListener('click',()=>confirmWearableNumber(Number(button.dataset.number))));
  $('#flip-receipt').addEventListener('click',()=>setReceiptFace(ui.receiptFace==='front'?'back':'front'));
  $('#copy-json').addEventListener('click',async()=>{
    if(!ui.receiptEnvelope)return;
    try{await navigator.clipboard.writeText(JSON.stringify(ui.receiptEnvelope,null,2));showToast('Illustrative receipt JSON copied.');}
    catch{showToast('Clipboard unavailable. Select the JSON from the receipt back.');}
  });
  $$('[data-phase]').forEach(button=>button.addEventListener('click',()=>{ui.onboardPhase=Number(button.dataset.phase);renderOnboarding();}));
  $('#onboard-back').addEventListener('click',()=>{ui.onboardPhase=Math.max(0,ui.onboardPhase-1);renderOnboarding();});
  $('#onboard-next').addEventListener('click',()=>{
    if(ui.onboardPhase<2){ui.onboardPhase+=1;renderOnboarding();}
    else{closeModal();showToast('Illustrative setup reviewed. No permissions were changed.');}
  });
  $('#beliefs-toggle').addEventListener('click',()=>{
    ui.beliefs=!ui.beliefs;renderOnboarding();
  });
  $$('[data-studio-tab]').forEach(button=>button.addEventListener('click',()=>setStudioTab(button.dataset.studioTab)));
  $$('[data-studio-tab]').forEach(button=>button.addEventListener('keydown',event=>{
    if(!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;
    event.preventDefault();const tabs=['binder','brand','auditor'],idx=tabs.indexOf(button.dataset.studioTab);
    const next=event.key==='Home'?0:event.key==='End'?2:(idx+(event.key==='ArrowRight'?1:-1)+tabs.length)%tabs.length;
    setStudioTab(tabs[next],true);
  }));
  $$('[data-preview]').forEach(button=>button.addEventListener('click',()=>setPreview(button.dataset.preview)));
  $('#brand-input').addEventListener('input',event=>{
    const value=event.target.value.trim()||'Unnamed candidate';
    $('#brand-value').textContent=value;
    $('#brand-ipa').textContent=value.toLowerCase()==='compliahead'?'Illustrative IPA: /kəmˈplaɪ əˌhɛd/':'IPA requires specialist linguistic review.';
  });
  $('#brand-check').addEventListener('click',()=>showToast('Limited search results — not legal trademark clearance.'));
  document.addEventListener('keydown',handleGlobalKeys);
  $$('.overlay').forEach(overlay=>overlay.addEventListener('pointerdown',event=>{
    if(event.target===overlay)closeModal();
  }));
  setStudioTab('binder');setPreview('diff');render();
})();
