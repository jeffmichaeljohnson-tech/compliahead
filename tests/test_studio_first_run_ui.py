"""Layout and first-visit behavior in a disposable browser using synthetic data."""
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from tests.studio_browser_support import find_chromium_binary, run_chromium_dom

STATIC = ROOT / "apps/command_center/static"
BROWSER = find_chromium_binary()


def _run_chromium(user_data_dir: Path, url: str, *, window_size: str | None = None, budget_ms: int = 2500, timeout: int = 45) -> subprocess.CompletedProcess[str]:
    assert BROWSER is not None
    return run_chromium_dom(BROWSER, user_data_dir, url, window_size=window_size, budget_ms=budget_ms, timeout=timeout)

MOCK = """
const seen = [], checked = [];
const scope = {mode: 'all_files', selected_folders: []};
const organizer = {status:'SCAN_COMPLETE', scan_scope:scope, last_organized_iso:'2026-12-23T06:17:36Z',
  scan_evidence: {files_seen:0,text_files_read:0,source_file_count:0,media_count:0,policy_count:0,
    unreadable_count:0,oversized_count:0,control_count:0,verified_count:0},
  binder_deliverables: [{filename:'03_report.json',sha256:'b'.repeat(64),title:'Control report',standard:'Review only'}],
  staged_fixes: ['PRIVACY_AI_DISCLOSURE_SYNC.md', 'A'.repeat(150)+'.html'].map((filename,i) =>
    ({fix_id:'draft'+i, filename, sha256:'a'.repeat(16), standard:'Sample', title:'Review a suggested change'}))};
const market = {states:[], revision:null, options:{CA:'California',DC:'District of Columbia'}};
const model = {selected_compliance_mode:'emergency', can_start_scan: true, project_name:'Example', state_markets:market,
  service:{watch_scope:'all_files'}, organizer:{status:'WAITING_FOR_SCAN'}, onboarding_state:{}};
window.fetch = async (url, init={}) => {
  let result = model;
  if (url === '/api/connections') {
    checked.push(JSON.parse(init.body));
    result = {status:'public_read',checked_at:'2026-12-23T06:17:36Z'};
  }
  if (url.includes('/fix-preview?')) {
    const fix = url.split('=')[1];
    if (fix === 'draft0') await new Promise(resolve => setTimeout(resolve,70));
    result = {title:fix, standard:'Example', fix_id:fix, staged_sha256:'a'.repeat(64), unified_diff:fix};
  }
  if (url === '/api/autopilot/scan-now') {
    const body = JSON.parse(init.body);
    seen.push(body);
    Object.assign(model,{organizer,can_start_scan:false,ok:true,state_markets:{...market,...body.state_markets,revision:1}});
  }
  if (url.endsWith('/onboarding-state')) result={ok:true,onboarding_state:JSON.parse(init.body).state};
  return {status:200,ok:true,json:async()=>result};
};
"""

EXERCISE = """
window.addEventListener('load',async()=>{
  const id = name=>document.getElementById(name);
  const tick = ()=>new Promise(resolve=>setTimeout(resolve,15));
  const click = async node=>{ node.click(); await tick(); };
  const check = (ok,msg)=>{ if(!ok) throw new Error(msg); };
  const within = (child,parent)=>{
    const c = child.getBoundingClientRect(), p = parent.getBoundingClientRect();
    return c.width>0 && c.height>0 && c.left>=p.left-1 && c.right<=p.right+1 &&
      c.top>=p.top-1 && c.bottom<=p.bottom+1;
  };
  try {
    await tick();
    check(id('view-onboarding').offsetWidth>0,'Legacy Chrome link must open setup');
    check(!seen.length,'Opening setup must not scan');
    const tier=id('select-compliance-tier');
    check([...tier.options].map(o=>o.value).join() === 'emergency,enterprise,builder,shield,skip','level order');
    check(tier.options[0].textContent.includes('Release Control') && tier.value==='emergency','saved level');
    tier.value='skip';
    tier.dispatchEvent(new Event('change',{bubbles:true}));
    await window.CompliAheadOnboarding.refreshStatus();
    check(tier.value==='skip','refresh replaced manual selection');
    await click(id('state-summary'));
    await click(document.querySelector('#state-options input[value=CA]'));
    for (const slide of [1,2,3,4,5,2]) {
      await click(document.querySelector('[data-slide-jump="'+slide+'"]'));
      if(slide===3){
        check(!checked.length,'No automatic GitHub checks');
        const repo = id('github-repo');
        repo.value = 'sample/demo';
        await click(id('github-check'));
        check(checked.length===1 && checked[0].authorized===true && checked[0].repository===repo.value &&
              checked[0].action==='github_check' && id('github-result').textContent.includes('Public repository readable'),
              'Missing GitHub read confirmation');
        repo.value = 'other/demo';
        repo.dispatchEvent(new Event('input'));
        check(!id('github-result').textContent,'Previous check shown for another repository');
      }
      check(id('onboard-slide-'+slide).offsetWidth>0,'Missing step '+slide);
      check(document.documentElement.scrollWidth<=innerWidth+1,'Overflow on step '+slide);
    }
    await click(id('btn-first-scan'));
    check(seen.length===1 && seen[0].state_markets.states[0]==='CA','Market selection missing');
    const lines=id('scan-evidence').textContent;
    check(lines.includes('No eligible files') && lines.includes('No controls checked') &&
          !lines.includes('100%'),'Empty scan feedback missing');
    const panel = id('scan-evidence');
    const ref = 'site/' + 'X'.repeat(190) + '.py:17';
    const prompt = {id:'privacy', title:'Privacy notice', state:'review',
      evidence:'OpenAI import found.',action:'Compare the notice with actual data use.'};
    Object.assign(organizer.scan_evidence, {files_seen:2,source_file_count:1,text_files_read:2,
      result:'PROJECT_CHECKS',project_checks:[prompt]});
    organizer.scan_evidence.files_seen = 3;
    model.worker = {metadata_limit:2};
    organizer.local_review_sources = {privacy:[ref, '<img src=x>']};
    await window.CompliAheadOnboarding.refreshStatus();
    check(panel.textContent.includes('1 to review') && panel.textContent.includes(prompt.action)
      && panel.textContent.includes(ref) && !panel.querySelector('img'),'Review evidence missing');
    check(panel.textContent.includes('first 2 files plus policy documents'),'Missing background coverage limit');
    model.worker.metadata_limit = 3;
    await window.CompliAheadOnboarding.refreshStatus();
    check(!panel.textContent.includes('plus policy documents'),'Stale coverage limit');
    check(panel.textContent.includes('Supported media files 0') &&
      panel.textContent.includes('MP4, MOV, PNG, WebP, WAV and MP3') &&
      panel.textContent.includes('first and last 64 KiB'),'Missing media sample limits');
    check(within(panel.querySelector('bdi'),panel) && panel.scrollWidth<=panel.clientWidth+1,'Source reference overflow');
    organizer.scan_evidence.project_checks = [{id:'manifest', title:'Review the dependency file',
      state:'unknown', evidence:'Could not parse a package manifest as JSON.', action:'Check the file format.'}];
    organizer.local_review_sources = {manifest:['site/package.json']};
    await window.CompliAheadOnboarding.refreshStatus();
    check(panel.textContent.includes('1 unconfirmed') && panel.textContent.includes('site/package.json') &&
      panel.textContent.includes('Check the file format.'),'Dependency file recovery missing');
    organizer.local_review_sources = {privacy:[ref]};
    for (const rows of [[null], [prompt, prompt], [{...prompt, state:['review']}],
        [{...prompt, evidence:' '}], [{...prompt, source_path:'local'}], [{...prompt, id:'media'}]]) {
      organizer.scan_evidence.project_checks = rows;
      await window.CompliAheadOnboarding.refreshStatus();
      check(panel.textContent.includes('unavailable') && !panel.textContent.includes(ref),'Malformed report');
    }
    organizer.scan_evidence.project_checks = [prompt];
    organizer.status = 'SCAN_ERROR';
    await window.CompliAheadOnboarding.refreshStatus();
    check(!panel.textContent.includes(ref) && !panel.textContent.includes(prompt.title),'Stale evidence');
    organizer.status = 'SCAN_COMPLETE';
    await window.CompliAheadOnboarding.refreshStatus();
    const buttons=[...document.querySelectorAll('#org-fixes-list [data-fix-id]')];
    check(buttons.length===2,'Missing review actions');
    for(const button of buttons) {
      check(within(button,button.closest('.binder-row')),'Review button outside row');
      check(within(button,id('org-fixes-list')),'Review button outside list');
    }
    check(document.documentElement.scrollWidth<=innerWidth+1,'Organizer overflow');
    const fetchSaved = window.fetch;
    window.fetch = async (url, init) => {
      if (url.includes('/fix-preview?')) return {status:200,json:async()=>({
        fix_id:'draft1',staged_sha256:'c'.repeat(64),unified_diff:'other revision'})};
      if (url.includes('/deliverable?')) return {status:200,json:async()=>({
        id:'03_report.json',sha256_recorded:'c'.repeat(64),sha256_computed:'c'.repeat(64),
        digest_matches_manifest:true,text:'other report'})};
      return fetchSaved(url,init);
    };
    for (const control of [buttons[1], document.querySelector('[data-deliverable-id]')]) {
      await click(control);
      check(!id('org-detail-body').textContent && id('org-detail-title').textContent.includes('changed') &&
        id('btn-org-apply-fix').classList.contains('is-hidden'),'Preview from a different scan');
    }
    window.fetch = fetchSaved;
    await click(buttons[0]); await click(buttons[1]);
    await new Promise(resolve=>setTimeout(resolve,90));
    check(id('org-detail-body').textContent==='draft1','Previous diff replaced current selection');
    const refresh = window.CompliAheadOnboarding.refreshSavedScan;
    const closed = ()=>id('org-detail-panel').classList.contains('is-hidden') &&
      !id('org-detail-body').textContent && id('btn-org-apply-fix').classList.contains('is-hidden');
    const scans = seen.length;
    model.worker = {last_error:'OSError'};
    await refresh();
    check(id('org-detail-body').textContent==='draft1' && panel.textContent.includes('Last saved scan') &&
      id('org-pill-daemon').textContent.includes('monitoring failed'),'Monitor warning invalidated saved scan');
    organizer.binder_deliverables[0].sha256='changed-within-one-second';
    await refresh();
    check(closed(),'Changed report left stale preview open');
    await click(document.querySelector('[data-fix-id="draft0"]'));
    organizer.status='FOLDER_UNAVAILABLE';
    await refresh();
    await new Promise(resolve=>setTimeout(resolve,90));
    check(closed() && !id('btn-download-binder-zip').hasAttribute('href'),'Late preview or outdated ZIP');
    const originalFetch = window.fetch;
    let resume;
    window.fetch = () => new Promise(resolve=>{ resume = resolve; });
    const pending = refresh();
    window.fetch = originalFetch;
    organizer.status='SCAN_COMPLETE';
    await refresh();
    resume({status:503,json:async()=>({})});
    await pending;
    check(id('btn-download-binder-zip').hasAttribute('href'),'Late error replaced newer scan');
    await click(document.querySelector('[data-fix-id="draft1"]'));
    window.fetch = async()=>{throw Error('offline');};
    await refresh();
    window.fetch = originalFetch;
    check(closed() && !id('btn-download-binder-zip').hasAttribute('href'),'Status error left previous results');
    check(seen.length===scans && tier.value==='skip','Refresh changed selections or started a scan');
    document.body.dataset.result='pass-'+innerWidth;
  } catch(e) { document.body.dataset.result='failed-'+e.message; }
  parent.postMessage(document.body.dataset.result, '*');
});
"""


def fixture():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    css = "\n".join((STATIC / name).read_text(encoding="utf-8") for name in re.findall(r'href="/static/([\w.-]+\.css)', html))
    html = re.sub(r'<link [^>]+>|<script[^>]*>.*?</script>', '', html, flags=re.S)
    html = html.replace("</head>", "<style>" + css + "</style></head>")
    html = html.replace('id="studio-start"', 'id="studio-start" hidden')
    html = html.replace('id="studio-session" hidden', 'id="studio-session"')
    script = MOCK + "\n" + (STATIC / "onboarding.js").read_text(encoding="utf-8") + "\n" + (STATIC / "organizer_detail.js").read_text(encoding="utf-8") + "\n" + EXERCISE
    return html.replace("</body>", "<script>" + script + "</script></body>")


class StudioDraftUI(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node required for offline UI checks")
    def test_reopen_replacement_and_discard_superseded_choices(self):
        script = r"""
const assert = require("node:assert/strict");
const vm = require("node:vm");
const code = require("node:fs").readFileSync("onboarding.js", "utf8");
const model = {level_revision:"1812345678901234567", selected_compliance_mode:"shield",
  organizer:{status:"WAITING_FOR_SCAN"}, service:{}, can_start_scan:true, onboarding_state:{},
  state_markets:{states:[],revision:null,options:{CA:"California"}}};
const scans = [];
let incomplete = true;
async function open() {
  const events = {};
  const nodes = {"btn-save-draft":{}, "setup-draft-status":{}, "first-scan":{}, "btn-first-scan":{}, "state-options":{appendChild(){}}};
  const tiers = ["shield", "enterprise", "emergency"].map(tier => ({
    classList:{toggle(){}}, closest:q=>q==="[data-compliance-tier]" ? {getAttribute:()=>tier} : null,
    getAttribute:()=>tier, setAttribute(k,v){this[k]=v;}
  }));
  const document = {
    readyState:"complete", getElementById:id=>nodes[id], addEventListener:(k,f)=>events[k]=f,
    querySelectorAll:q=>q==="[data-compliance-tier]" ? tiers : [],
    createElement:()=>({appendChild(){},addEventListener(){}})
  };
  const fetch = async (url, options) => {
    if (url.endsWith("/onboarding-state")) {
      model.onboarding_state=JSON.parse(options.body).state;
      if (incomplete) return {status:200,json:async()=>({ok:true,onboarding_state:{...model.onboarding_state,regions:[]}})};
      model.onboarding_state.regions.reverse();
    }
    if (url.endsWith("/scan-now")) scans.push(JSON.parse(options.body));
    return {status:200,json:async()=>({...model,csrf_token:"mock",ok:true})};
  };
  const window = {location:{search:""}};
  vm.runInNewContext(code, {window, document, fetch, URLSearchParams, setTimeout:setImmediate, clearTimeout:clearImmediate});
  await new Promise(setImmediate);
  const click = target=>events.click({target, preventDefault(){}});
  return {selected:()=>tiers.filter(t=>t["aria-checked"]==="true").map(t=>t.getAttribute()),
    retry:()=>click({closest:q=>q==="#btn-save-draft" ? nodes["btn-save-draft"] : null}),
    warning:()=>nodes["setup-draft-status"].textContent,
    edit:()=>click(tiers[1]), refresh:()=>window.CompliAheadOnboarding.refreshStatus(),
    scan:()=>click({closest:q=>q==="#btn-first-scan" ? nodes["btn-first-scan"] : null})};
}
(async()=>{
  const initial=await open();
  assert.deepEqual(initial.selected(),["shield"]);
  await initial.edit();
  await new Promise(setImmediate);
  assert.match(initial.warning(),/unconfirmed/);
  incomplete = false;
  await initial.retry();
  assert.equal(initial.warning(),"");
  assert.equal(model.onboarding_state.draft_tier,"enterprise");
  assert.equal(model.onboarding_state.draft_tier_revision,model.level_revision);
  Object.assign(model.onboarding_state,{cpu_mode:"all_cores",auto_stage_fixes:false,state_markets:["CA"],state_markets_revision:null});
  const resumed=await open();
  assert.deepEqual(resumed.selected(),["enterprise"]);
  assert.equal(scans.length,0);
  await resumed.scan();
  assert.equal(scans[0].cpu_mode,"all_cores");
  assert.equal(scans[0].auto_stage_fixes,false);
  assert.equal(scans[0].compliance_tier,"enterprise");
  assert.equal(scans[0].level_revision,model.level_revision);
  assert.deepEqual(scans[0].state_markets.states,["CA"]);
  model.level_revision="1812345678901234568";
  model.selected_compliance_mode="emergency";
  model.state_markets.revision="new";
  await resumed.refresh();
  assert.deepEqual(resumed.selected(),["emergency"]);
  const fresh=await open();
  assert.deepEqual(fresh.selected(),["emergency"]);
  await fresh.scan();
  assert.equal(scans[1].compliance_tier,undefined);
  assert.equal(scans[1].state_markets,undefined);
})();
"""
        result = subprocess.run(["node", "-e", script], cwd=STATIC, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)


@unittest.skipUnless(BROWSER, "Chromium or Google Chrome required for layout checks")
class StudioUI(unittest.TestCase):
    def test_auditor_drops_previous_results_and_ignores_late_reads(self):
        html = re.sub(r'<link [^>]+>|<script[^>]*>.*?</script>', '', (STATIC / "auditor.html").read_text(encoding="utf-8"), flags=re.S)
        script = (STATIC / "auditor.js").read_text(encoding="utf-8") + """
const id = name => document.getElementById(name);
const tick = () => new Promise(resolve => setTimeout(resolve, 15));
const report = {integrity_ok:true, digests_ok:true, chain_binding_ok:true, conformity:"sample verdict", zip_sha256:"a".repeat(64)};
let status = 200;
window.fetch = async url => ({ok:status===200, status,
  json:async()=>status===200 ? report : {error:"BINDER_CHANGED"}, arrayBuffer:async()=>new ArrayBuffer(1)});
window.CompliAheadOfflineVerifier = {verifyBinderZip: async()=>report};
const file = id("auditor-file"), button = id("btn-auditor-verify-file");
const clean = () => ["auditor-integrity","auditor-offline-integrity"].every(
    key=>!id(key).classList.contains("badge-success")) &&
    ["auditor-output","auditor-offline-output"].every(key=>!id(key).textContent.includes("integrity_ok")) &&
    !id("auditor-conformity").textContent.includes("sample verdict");
const choose = f => {
  Object.defineProperty(file,"files",{value:f?[f]:[],configurable:true});
  file.dispatchEvent(new Event("change"));
};
const good = {arrayBuffer:async()=>new ArrayBuffer(1)};
(async()=>{
  choose(good); button.click(); await tick();
  if(!id("auditor-offline-integrity").classList.contains("badge-success")) return;
  choose({arrayBuffer:async()=>{throw Error("fixture");}});
  if(!clean()) return;
  button.click(); await tick();
  if(!clean() || !id("auditor-output").textContent.includes("could not be read")) return;
  let resolveEarlier;
  choose({arrayBuffer:()=>new Promise(r=>{resolveEarlier=r;})}); button.click();
  choose(null); button.click();
  resolveEarlier(new ArrayBuffer(1)); await tick();
  if(!clean()) return;
  choose(good); button.click(); await tick();
  status=409; id("btn-auditor-verify-local").click(); await tick();
  if(!clean() || !id("auditor-integrity").textContent.toLowerCase().includes("scan")) return;
  status=200;
  const local = id("btn-auditor-verify-local");
  let reads=0, observed=0, mismatch=false;
  window.fetch=async (url,init) => {
    if(url.endsWith("bootstrap-meta")) return {ok:true,json:async()=>({})};
    reads++;
    const body=JSON.parse(init.body);
    if(!body.use_local_binder || !body.include_local_zip) throw Error("snapshot required");
    return {ok:true,json:async()=>({...report,local_zip_b64:"Aw=="})};
  };
  window.CompliAheadOfflineVerifier.verifyBinderZip=async bytes=>{
    observed=bytes[0];
    return mismatch ? {...report,zip_sha256:"b".repeat(64)} : report;
  };
  local.click(); await tick();
  if(reads!==1 || observed!==3 || id("auditor-output").textContent.includes("Aw==") ||
     !id("auditor-integrity").classList.contains("badge-success")) return;
  mismatch=true; local.click(); await tick();
  if(!clean() || !id("auditor-integrity").textContent.includes("same ZIP")) return;
  let finish;
  window.CompliAheadOfflineVerifier.verifyBinderZip=()=>new Promise(resolve=>{finish=resolve;});
  local.click(); await tick(); choose(null); finish(report); await tick();
  if(!clean()) return;
  report.integrity_ok=false; report.chain_binding_ok=false;
  window.fetch=async()=>({ok:true,json:async()=>report});
  window.CompliAheadOfflineVerifier.verifyBinderZip=async()=>report;
  choose(good); button.click(); await tick();
  const message=id("auditor-integrity").textContent.toLowerCase();
  if(message.includes("match") && message.includes("ledger") &&
     !id("auditor-integrity").classList.contains("badge-success")) document.body.dataset.verdict="pass";
})();
"""
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "audit.html"
            page.write_text(html.replace("</body>", "<script>" + script + "</script></body>"), encoding="utf-8")
            result = _run_chromium(Path(tmp) / "profile", page.as_uri(), budget_ms=2500)
            self.assertEqual(result.returncode, 0)
            self.assertTrue(re.search(r'<body[^>]*data-verdict="pass"', result.stdout), "Auditor display failed")

    def test_empty_markets_and_organizer_saved_selection(self):
        exercise = """
const original=window.fetch;
let requests=0;
window.fetch=async(url,init)=>{
  if(url.endsWith("onboard-install") || url.endsWith("scan-now")) requests++;
  return original(url,init);
};
window.addEventListener("load",async()=>{
  const wait=()=>new Promise(resolve=>setTimeout(resolve,30));
  const el=s=>document.querySelector(s);
  const click=async s=>{el(s).click(); await wait();};
  const check=(ok,msg)=>{ if(!ok) throw Error(msg); };
  try {
    await wait();
    await click("[data-region=us]");await click("[data-region=eu]");
    check(el("#btn-first-scan").disabled && el("#btn-card-primary").disabled,"empty market scan enabled");
    await click('[data-slide-jump="5"]');
    document.dispatchEvent(new KeyboardEvent("keydown",{key:"ArrowRight"}));
    await click("#btn-card-primary");
    check(!requests && el("#onboard-slide-1").offsetWidth,"empty markets accepted");
    await click("[data-region=us]");
    await click('[data-slide-jump="2"]');
    check(!el("#btn-first-scan").disabled && el("#onboard-slide-2").offsetWidth,"market recovery");
    model.organizer={...organizer,regions:["eu"]};
    model.can_start_scan=false;
    model.service.onboarding_profile={scale:"enterprise",regions:["eu"]};
    model.onboarding_state={scale:"solo",regions:["us"]};
    await window.CompliAheadOnboarding.refreshStatus();
    await new Promise(resolve=>setTimeout(resolve,320));
    check(el("#org-pill-markets").textContent.endsWith("EU") &&
          el("#org-pill-team").textContent==="Team: Enterprise · Draft team: Solo / Indie","draft replaced saved markets");
    check(el("#adv-onboarding-summary").textContent.includes("Markets: US"),"draft lost");
    model.organizer.regions=["global"];
    await window.CompliAheadOnboarding.refreshSavedScan();
    check(!requests && el("#org-pill-markets").textContent.endsWith("Global"),"saved markets stale");
    document.body.dataset.recovery="pass";
  } catch(error) {document.body.dataset.recovery=error.message;}
});
"""
        self.check_recovery(exercise, "?view=onboarding")

    def test_delayed_setup_restores_scoped_profile_and_retries_only_draft(self):
        self.check_recovery("""
model.can_start_scan=false;
model.service={watch_scope:"workspace_only",onboarding_profile:{
  scale:"enterprise", regions:["eu"], selected_folders:["site/"], always_on:true
}};
model.onboarding_state={slide:1, always_on:true};
const get = key=>document.getElementById(key), original=window.fetch;
let resolveStatus;
const waiting = new Promise(resolve=>{resolveStatus=resolve;});
const writes=[];
window.fetch=async (url,opts)=>{
  if(url.endsWith("/autopilot/status")) await waiting;
  if(opts?.method==="POST") {
    writes.push([url, JSON.parse(opts.body).state]);
    if(writes.length===1) return {status:503,json:async()=>({})};
  }
  return original(url,opts);
};
window.addEventListener("load",async()=>{
  const check=(ok,msg)=>{if(!ok) throw Error(msg);};
  const wait=ms=>new Promise(resolve=>setTimeout(resolve,ms));
  try {
    document.dispatchEvent(new KeyboardEvent("keydown",{key:"ArrowRight"}));
    get("btn-card-primary").click();
    await wait(320);
    check(!writes.length && get("setup-card").hidden,"defaults saved before status");
    resolveStatus();
    await wait(30);
    check(get("onboard-slide-1").offsetWidth && get("slide1-selection-summary").textContent.includes("Enterprise"),"profile");
    get("btn-card-primary").click();
    await wait(320);
    check(get("ca-scope-label").textContent==="1 folder selected" &&
      document.querySelector("[data-folder-chip]").textContent==="site/","saved folders");
    const retry=get("btn-save-draft");
    check(retry.offsetWidth && get("setup-draft-status").textContent.includes("unconfirmed") &&
      !get("org-worker-heartbeat").textContent.includes("saved"),"save failure missing");
    retry.click(); await wait(30);
    check(writes.length===2 && writes.every(([url,d])=>url.endsWith("/onboarding-state") &&
      d.watch_scope==="workspace_only" && d.selected_folders.join()==="site/" &&
      d.regions.join()==="eu" && !d.always_on) && retry.hidden && !get("setup-draft-status").textContent,"retry");
    document.body.dataset.recovery="pass";
  } catch(error) {document.body.dataset.recovery=error.message;}
});
""", "?view=onboarding")

    def test_resume_draft_can_scan_without_reselecting(self):
        self.check_recovery("""
model.selected_compliance_mode=null;
model.onboarding_state={regions:["us"],watch_scope:"all_files",draft_tier:"enterprise",slide:2};
window.addEventListener("load",()=>{
  const get=id=>document.getElementById(id);
  const tier=document.querySelector('[data-compliance-tier="enterprise"]');
  const ok=get("onboard-slide-2").offsetWidth && !get("btn-first-scan").disabled &&
           tier.getAttribute("aria-checked")==="true" && !seen.length;
  document.body.dataset.recovery=ok?"pass":"resume failed";
});
""", "")

    def test_malformed_draft_requires_new_market_and_scope_choices(self):
        self.check_recovery("""
model.onboarding_state={regions:"eu", selected_folders:null, slide:3.5};
window.addEventListener("load",async()=>{
  const get=id=>document.getElementById(id);
  try {
    if(!get("onboard-slide-1").offsetWidth || !get("btn-card-primary").disabled ||
       !get("setup-error").textContent) throw Error("missing recovery");
    document.querySelector("[data-region=us]").click();
    get("btn-card-primary").click();
    if(!get("onboard-slide-2").offsetWidth || !get("btn-first-scan").disabled ||
       get("ca-scope-label").textContent!=="No project files selected") throw Error("scope expanded");
    get("btn-toggle-scope").click();
    if(get("btn-first-scan").disabled || seen.length) throw Error("explicit selection unavailable");
    document.body.dataset.recovery="pass";
  } catch(error) {document.body.dataset.recovery=error.message;}
});
""", "?view=onboarding")

    def test_recover_first_scan_and_confirm_monitor_changes(self):
        exercise = """
const id = key=>document.getElementById(key);
const wait = ()=>new Promise(resolve=>setTimeout(resolve,35));
const check = (ok,msg)=>{ if(!ok) throw Error(msg); };
const original = window.fetch;
let available=false, scans=0, toggles=0, release, rejected=0;
window.addEventListener("unhandledrejection", ev=>{rejected++;ev.preventDefault();});
window.fetch=async (url,opts)=>{
  if(url.endsWith("/autopilot/status") && !available) throw Error("offline");
  if(url.endsWith("/scan-now")) {
    scans++;
    await original(url,opts);
    available=false;
    throw Error("no response");
  }
  if(url.endsWith("/cpu-mode")) throw Error("lost settings response");
  if(url.endsWith("/toggle-service")) {
    toggles++;
    if(toggles===1) { await new Promise(done=>{release=done;}); throw Error("no reply"); }
    if(toggles===2) return {status:409,json:async()=>({ok:false})};
    model.service.installed=JSON.parse(opts.body).enable;
    model.worker={worker_running:model.service.installed, activity:model.service.installed?"running":"unobserved"};
    return {status:200,json:async()=>({ok:true})};
  }
  return original(url,opts);
};
window.addEventListener("load",async()=>{
  const click=async el=>{el.click();await wait();};
  try {
    await wait();
    const retry=id("btn-check-scan-status"), review=id("btn-review-saved-scan"), load=id("btn-load-setup");
    check(!load.hidden && id("setup-card").hidden && !retry.hidden && id("first-scan").hidden,"initial status unavailable");
    available=true;
    model.can_start_scan="true";
    await click(load);
    check(!scans && !load.hidden && !retry.hidden && id("first-scan").hidden,"invalid permission enabled scan");
    model.can_start_scan=true;
    model.onboarding_state={watch_scope:"workspace_only", selected_folders:["site/"],regions:["eu"]};
    await click(load);
    await click(document.querySelector('[data-slide-jump="2"]'));
    check(!scans && retry.hidden && !id("first-scan").hidden,"status retry started scan");
    check(id("ca-scope-label").textContent==="1 folder selected","retry lost scope");
    await click(id("btn-first-scan"));
    check(scans===1 && !retry.hidden && id("first-scan").hidden,"lost scan response");
    available=true;
    await click(retry);
    check(!review.hidden && id("first-scan").hidden,"saved scan recovery");
    check(seen[0].first_scope.selected_folders.join()==="site/" && seen[0].first_scope.regions.join()==="eu","scan scope changed");
    await click(review);
    check(scans===1 && id("view-organizer").offsetWidth>0,"opened saved results");
    const balanced=document.querySelector('[data-org-cpu-mode="balanced"]');
    await click(balanced);
    check(!balanced.disabled && id("org-cpu-status").textContent.includes("confirm"),"CPU failure recovery");
    const power=id("btn-toggle-daemon-power"), label=id("org-monitor-status");
    power.click(); power.click(); await wait();
    check(toggles===1 && power.disabled,"duplicate request");
    release(); await wait();
    check(!rejected && label.textContent.includes("confirm") && !power.disabled,"lost toggle response");
    await click(power);
    check(toggles===2 && label.textContent.includes("confirm") && power.textContent.includes("Enable"),"refused toggle");
    await click(power);
    check(label.textContent.includes("started") && power.textContent.includes("Stop"),"start confirmation");
    for(const [state,word] of [["starting","starting"],["waiting","Waiting"],["stale","out of date"],["unknown","unavailable"]]){
      model.worker.activity=state;
      await window.CompliAheadOnboarding.refreshStatus();
      const badge=id("org-pill-daemon");
      check(badge.textContent.includes(word) && !badge.classList.contains("badge-success"),"monitor label "+state);
    }
    available=false; await click(power);
    check(label.textContent.includes("confirm") && power.disabled && !id("btn-check-organizer-status").hidden,"unconfirmed stop");
    available=true; await click(id("btn-check-organizer-status"));
    check(!power.disabled && power.textContent.includes("Enable") && scans===1 && toggles===4,"status replayed change");
    document.body.dataset.recovery="pass";
  } catch(error) {document.body.dataset.recovery=error.message;}
});
"""
        self.check_recovery(exercise, "?view=onboarding")

    def test_rescan_failure_disables_downloads_until_success(self):
        exercise = """
Object.assign(model, {organizer, can_start_scan:false, onboarding_state:{v5_setup_completed:true}});
const normal = window.fetch;
let attempts = 0;
window.fetch = async (url, init={}) => {
  if(url !== '/api/autopilot/scan-now') return normal(url,init);
  attempts++;
  if(attempts===1) {
    model.organizer = {status:'SCAN_ERROR', scan_scope:scope, binder_deliverables:[]};
    return {status:503,json:async()=>({error:'SCAN_UNCONFIRMED'})};
  }
  model.organizer = organizer;
  return {status:200,json:async()=>model};
};
window.addEventListener('load', async()=>{
  const id = name=>document.getElementById(name);
  const wait = ()=>new Promise(resolve=>setTimeout(resolve,60));
  const disabled = ()=>['btn-download-binder-zip','btn-slide6-download-zip'].every(
    key=>id(key).getAttribute('aria-disabled')==='true' && !id(key).hasAttribute('href'));
  await wait();
  const btn = id('btn-organizer-scan-now');
  if(id('btn-download-binder-zip').getAttribute('aria-disabled')!=='false') return;
  document.querySelector('[data-fix-id="draft1"]').click();
  await wait();
  if(!id('org-detail-body').textContent) return;
  btn.click();
  if(!disabled() || id('org-detail-body').textContent) return;
  await wait();
  if(!disabled() || btn.disabled) return;
  await window.CompliAheadOnboarding.refreshStatus();
  if(!disabled() || !id('scan-evidence').textContent.includes('Scan again')) return;
  model.organizer.status='FOLDER_UNAVAILABLE';
  await window.CompliAheadOnboarding.refreshStatus();
  if(!disabled() || !id('scan-evidence').textContent.includes('folder')) return;
  btn.click();
  await wait();
  if(attempts===2 && id('btn-download-binder-zip').getAttribute('href')==='/api/autopilot/binder.zip')
    document.body.dataset.recovery='pass';
});
"""
        self.check_recovery(exercise, "?view=organizer")

    def check_recovery(self, exercise, query):
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "recovery.html"
            page.write_text(fixture().replace(EXERCISE, exercise), encoding="utf-8")
            result = _run_chromium(Path(tmp) / "profile", page.as_uri() + query, budget_ms=2500)
            self.assertEqual(result.returncode, 0)
            marker = re.search(r'<body[^>]*data-recovery="([^"]+)"', result.stdout)
            self.assertIsNotNone(marker, "Recovery UI did not finish")
            self.assertEqual(marker[1], "pass")

    def test_steps_and_review_buttons(self):
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "example.html"
            page.write_text(fixture(), encoding="utf-8")
            for width in (360, 768, 1368):
                with self.subTest(width=width):
                    wrapper = Path(tmp) / "size.html"
                    wrapper.write_text(
                        '<!DOCTYPE html><body><script>addEventListener("message", event=>{'
                        'if(event.source===frames[0])document.body.dataset.result=event.data;});</script>'
                        f'<iframe width="{width}" height="920" src="example.html?tab=shields"></iframe></body>',
                        encoding="utf-8",
                    )
                    result = _run_chromium(Path(tmp) / str(width), wrapper.as_uri(), window_size=f"{width},960", budget_ms=2500)
                    self.assertEqual(result.returncode, 0)
                    marker = re.search(r'<body[^>]* data-result="([^"]+)"', result.stdout)
                    self.assertIsNotNone(marker, "Fixture did not finish")
                    self.assertEqual(marker[1], f"pass-{width}")

    def test_worker_status_requires_observation_and_uses_scan_count(self):
        html = re.sub(r'<link [^>]+>|<script[^>]*>.*?</script>', '', (STATIC / "os_layer.html").read_text(encoding="utf-8"), flags=re.S)
        mock = """
const mode = location.search.slice(1);
const status = {
  worker: {worker_running: ['running','stale','waiting','starting'].includes(mode), activity: mode, last_error: mode === 'failed' ? 'example' : ''},
  organizer: {status: 'SCAN_COMPLETE', binder_deliverables: [{filename: '01_record.md'}],
    scan_evidence: mode === 'legacy' ? undefined : {files_seen: 7}}
};
window.fetch = async url => new Response(JSON.stringify(url === '/api/autopilot/status' ? status : {}),
    {status: mode === 'offline' ? 503 : 200});
"""
        with tempfile.TemporaryDirectory() as tmp:
            script = mock + (STATIC / "os_layer.js").read_text(encoding="utf-8")
            page = Path(tmp) / "status.html"
            page.write_text(html.replace("</body>", "<script>" + script + "</script></body>"), encoding="utf-8")
            for mode, title, count in (("running", "Monitoring active", "7"),
                                       ("starting", "Background worker starting", "7"),
                                       ("waiting", "Waiting for a background scan", "7"),
                                       ("stale", "Background status out of date", "7"),
                                       ("idle", "Studio worker inactive", "7"),
                                       ("legacy", "Studio worker inactive", "--"),
                                       ("failed", "Background monitoring failed", "7"),
                                       ("offline", "Worker status unavailable", "--")):
                with self.subTest(mode=mode):
                    result = _run_chromium(Path(tmp) / "profile", page.as_uri() + "?" + mode, budget_ms=1500)
                    self.assertEqual(result.returncode, 0)
                    for field, expected in (("guardian-title", title), ("telemetry-sources", count)):
                        value = re.search(f'id="{field}">([^<]+)<', result.stdout)
                        self.assertIsNotNone(value)
                        self.assertEqual(value[1], expected)
