"""OS Layer status and binder actions in an offline browser with synthetic responses."""
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

STATIC = Path(__file__).resolve().parents[1] / "apps/command_center/static"
MAC = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
BROWSER = str(MAC) if MAC.is_file() else shutil.which("chromium") or shutil.which("google-chrome")
LINUX_CHROME_FLAGS = ["--no-sandbox", "--disable-dev-shm-usage"] if sys.platform.startswith("linux") else []

FIXTURE = """
const id = key => document.getElementById(key);
const wait = () => new Promise(resolve => setTimeout(resolve, 30));
const check = (ok, msg) => { if (!ok) throw Error(msg); };
const files = ['05_NIST_OSCAL_CONTINUOUS_ASSESSMENT.json','02_AI_SBOM_SPDX3.json',
               '03_ISO_42001_SOA_AND_READINESS.json'];
const saved = {status:'PARTIAL', last_organized_iso:'2026-12-23T06:15:00Z', scan_evidence:{files_seen:1},
  excluded_deliverables:['01_AI_SYSTEM_INVENTORY_AND_GDPR_ROPA.json','04_EU_AI_ACT_ANNEX_IV_DOSSIER.json'],
  binder_deliverables:files.map(filename=>({filename,bytes:12,sha256:'a'.repeat(64)}))};
const worker = {worker_running:true,activity:'running',last_error:'OSError'};
const report = {integrity_ok:false, digests_ok:true, chain_binding_ok:false, clauses:[
  {framework:'ISO/IEC 42001',status:'SECTIONS_PRESENT'}, {framework:'GDPR',status:'NOT_IN_BINDER'},
  {framework:'OSCAL',status:'SECTIONS_MISSING'}, {framework:'Example',status:'UNPARSEABLE'}]};
let current = saved, offline = false, verify = 200, late, hold = false;
const requests = [];
let cpuStatus=503;
const service={cpu_mode:"all_cores"};
const reply = (body,status=200) => ({status, json:async()=>structuredClone(body)});
window.fetch = async url => {
  requests.push(url);
  if (url.endsWith('/status')) return reply({organizer:current, worker, service},offline ? 503 : 200);
  if (url.endsWith('/cpu-mode')) {
    if(cpuStatus===200) service.cpu_mode="balanced";
    return reply({ok:cpuStatus===200,service},cpuStatus);
  }
  if (url.includes('/fix-preview?')) return reply({fix_id:'sample',filename:'sample.txt',
    staged_sha256:'f'.repeat(64),unified_diff:'other revision',already_applied:false});
  if (url.endsWith('/verify-binder')) {
    if (hold) return new Promise(resolve=>{late=()=>resolve(reply(report));});
    return reply(report, verify);
  }
  if (url.includes('/deliverable?')) {
    const name = url.split('=')[1];
    return reply({id:name, title:name, text:'local sample',sha256_recorded:'a'.repeat(64),sha256_computed:'a'.repeat(64),digest_matches_manifest:true});
  }
  return reply({});
};
"""

EXERCISE = """
window.addEventListener('load',async()=>{
  const click = async el => {el.click(); await wait();};
  const sync = ()=>click(document.querySelector('[data-adversary="refresh"]'));
  const rows = id('auditor-table-body'), summary = id('auditor-summary-copy');
  const zip = id('export-zip');
  try {
    await wait();
    check(id('guardian-title').textContent==='Background monitoring failed' &&
          id('telemetry-sources').textContent==='1' && !zip.disabled,'saved scan hidden');
    const scenario = key=>document.querySelector('[data-adversary="'+key+'"]');
    await click(scenario('pause')); await click(scenario('reset'));
    check(!requests.some(url=>url.endsWith('/toggle-service')), 'rehearsal changed live monitoring');
    check(id('scope-worker').disabled, 'missing service status enabled controls');
    worker.metadata_limit=2;
    current={...saved,scan_evidence:{files_seen:3}};
    await sync();
    check(id('scope-scan').textContent.includes('first 2 files plus policy documents') &&
      id('binder-scan-status').textContent.includes('full selection'), 'missing coverage limit');
    current=saved;
    await sync();
    check(!id('scope-scan').textContent.includes('plus policy documents'),'stale coverage limit');
    const eco=id('eco-toggle');
    eco.click(); eco.click(); await wait();
    check(eco.getAttribute("aria-pressed")==="false" && id("toast").textContent.includes("confirm") &&
          requests.filter(url=>url.endsWith("/cpu-mode")).length===1, "rejected CPU mode shown as saved");
    cpuStatus=200;
    await click(eco);
    check(eco.getAttribute("aria-pressed")==="true" && !eco.disabled, "CPU retry failed");
    current={...saved,status:"SCAN_COMPLETE",staged_fixes:[
      {fix_id:'sample',sha256:'e'.repeat(16),filename:'sample.txt'}]};
    await sync();
    await click(id('inspect-diff'));
    check(id('apply-staged-fix').hidden && !id('inspector-diff-lines').textContent &&
      id('apply-fix-status').textContent.includes('changed'), 'offered a different revision');
    await click(id('close-inspector'));
    current=saved; await sync();
    report.files=files.map(filename=>({path:'audit_binder/'+filename,recorded:'a'.repeat(64)}));
    for (const key of ['ropa','annex']) {
      const links = [...document.querySelectorAll('[data-evidence="'+key+'"]')];
      check(links.length===2 && links.every(el=>el.disabled && el.textContent.includes('Outside selected markets')),
            'excluded report enabled');
      links.forEach(el=>el.click());
      check(!requests.some(url=>url.includes('/deliverable?')), 'excluded report fetched');
    }
    await click(document.querySelector('[data-evidence="sbom"]'));
    check(id('document-source').textContent===files[1], 'wrong compact report');
    await click(id('close-inspector'));
    await click(id('expand-islands'));
    await click(document.querySelector('#studio-binder [data-evidence="oscal"]'));
    check(id('island-artifact-title').textContent===files[0], 'wrong expanded report');
    await click(document.querySelector('[data-studio-tab="auditor"]'));
    check(rows.rows.length===4 && rows.textContent.includes('ISO/IEC 42001Expected sections present') &&
      rows.textContent.includes('GDPRNot included') && rows.textContent.includes('OSCALExpected sections missing') &&
      rows.textContent.includes('ExampleReport unreadable') && summary.textContent.includes('Ledger history unverified'),
      'section checks or ledger message incorrect');
    await sync();
    check(rows.rows.length===4,'unchanged scan lost results');
    saved.binder_deliverables[0].sha256='b'.repeat(64);
    document.dispatchEvent(new Event('visibilitychange'));
    await wait();
    check(!rows.rows.length && !id('island-artifact-well').textContent,'old report retained');
    await click(id('auditor-reverify'));
    check(!rows.rows.length && summary.textContent.includes('match these reports'),'accepted a previous scan');
    report.files[0].recorded='b'.repeat(64);
    report.files.push(report.files[0]);
    await click(id('auditor-reverify'));
    check(!rows.rows.length,'accepted repeated report');
    report.files.pop();
    await click(id('auditor-reverify'));
    check(rows.rows.length===4,'reverification failed');
    report.worm_chain={reason:'EMPTY_LEDGER'};
    report.project_review_draft=true;
    await click(id('auditor-reverify'));
    check(summary.textContent.includes('No ledger checkpoints') &&
      summary.textContent.includes('Frameworks have not been assessed') &&
      rows.textContent.includes('Draft sections present'),'draft verification wording');
    report.draft_inventory_ok=false;
    await click(id('auditor-reverify'));
    check(summary.textContent.includes('Report list does not match'),'report inventory mismatch');
    report.draft_inventory_ok=true;
    report.clauses[2].missing_sections=['scan_consistency'];
    await click(id('auditor-reverify'));
    check(rows.textContent.includes('Scan details missing or inconsistent'), 'scan inconsistency label');
    verify=409;
    await click(id('auditor-reverify'));
    check(!rows.rows.length && !summary.textContent.includes('hashes match'),'old verification after refusal');
    hold=true;
    await click(id('auditor-reverify'));
    worker.last_error='';
    current={...saved,status:'FOLDER_UNAVAILABLE'};
    await sync();
    late(); await wait();
    check(!rows.rows.length && zip.disabled && id('auditor-reverify').disabled &&
      id('scope-scan').textContent.includes('Folder unavailable'),'late verification or obsolete export');
    check([...document.querySelectorAll('.binder-entry')].every(el=>el.disabled),'stale report links');
    current={...saved,status:'SCAN_ERROR'};
    await sync();
    check(id('guardian-title').textContent==='Monitoring active' && id('scope-scan').textContent.includes('failed')
      && id('telemetry-sources').textContent==='--' && zip.disabled,'monitor and scan error mixed');
    current=saved; await sync();
    check(!zip.disabled, 'saved scan did not recover');
    service.installed=false; service.watch_scope='workspace_only'; service.selected_folders=['site/'];
    worker.worker_running=false; worker.activity='unobserved';
    await sync();
    const toggle=id('scope-worker'), feedback=id('scope-worker-status');
    check(toggle.textContent.includes('Start') && !toggle.disabled, 'start unavailable with a saved scope');
    const savedFetch=window.fetch;
    let calls=0, releaseToggle;
    window.fetch=async (url,options)=>{
      if(!url.endsWith('/toggle-service')) return savedFetch(url,options);
      const body=JSON.parse(options.body);
      calls++;
      if(body.dry_os_register!==true || body.enable!==(calls!==3)) return reply({},409);
      if(calls===1) {await new Promise(done=>{releaseToggle=done;}); throw Error('lost response');}
      service.installed=body.enable;
      worker.worker_running=body.enable;
      worker.activity=body.enable?'starting':'unobserved';
      return reply({ok:true});
    };
    toggle.click();toggle.click();await wait();
    check(toggle.disabled && calls===1, 'duplicate monitoring change');
    releaseToggle();await wait();
    check(feedback.textContent.includes('unconfirmed') && !toggle.disabled, 'lost response retry');
    await click(toggle);
    check(toggle.textContent.includes('Stop') && feedback.textContent.includes('starting'),'start result');
    worker.activity='stale';await sync();
    check(feedback.textContent.includes('out of date'),'scope panel kept the previous start confirmation');
    await click(scenario('pause'));await click(scenario('reset'));
    check(id('guardian-title').textContent.includes('out of date') && calls===2,'reset changed stale monitoring');
    await click(toggle);
    check(toggle.textContent.includes('Start') && feedback.textContent.includes('inactive') && calls===3,'stop result');
    service.os_registration_confirmed=true;await sync();
    check(toggle.disabled,'external service changed from session controls');
    offline=true; await sync();
    check(zip.disabled && id('toast').textContent.includes('Could not refresh'),'false sync success');
    check(!requests.some(url=>url.includes('scan-now')), 'passive sync started a scan');
    document.body.dataset.regression='pass';
  } catch(e) {document.body.dataset.regression='failed '+e.message;}
});
"""


@unittest.skipUnless(BROWSER, "Chromium or Google Chrome required")
class StudioOSLayerUI(unittest.TestCase):
    def test_saved_scan_identity_and_verification_across_refreshes(self):
        html = (STATIC / "os_layer.html").read_text(encoding="utf-8")
        html = re.sub(r'<link [^>]+>|<script[^>]*>.*?</script>', '', html, flags=re.S)
        script = FIXTURE + (STATIC / "os_layer.js").read_text(encoding="utf-8") + EXERCISE
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "example.html"
            page.write_text(html.replace("</body>", "<script>" + script + "</script></body>"), encoding="utf-8")
            result = subprocess.run([
                BROWSER, "--headless=new", *LINUX_CHROME_FLAGS, "--disable-background-networking", "--disable-extensions",
                "--no-first-run", "--disable-sync", "--no-default-browser-check",
                "--user-data-dir=" + str(Path(tmp) / "profile"), "--virtual-time-budget=3000",
                "--dump-dom", page.as_uri() + "?host=tauri",
            ], capture_output=True, text=True, timeout=45)
            self.assertEqual(result.returncode, 0)
            marker = re.search(r'<body[^>]* data-regression="([^"]+)"', result.stdout)
            self.assertIsNotNone(marker, "OS Layer fixture did not finish")
            self.assertEqual(marker[1], "pass")
