"""OS Layer status and binder actions in an offline browser with synthetic responses."""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

STATIC = Path(__file__).resolve().parents[1] / "apps/command_center/static"
MAC = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
BROWSER = str(MAC) if MAC.is_file() else shutil.which("chromium") or shutil.which("google-chrome")

FIXTURE = """
const id = key => document.getElementById(key);
const wait = () => new Promise(resolve => setTimeout(resolve, 30));
const check = (ok, msg) => { if (!ok) throw Error(msg); };
const files = ['05_NIST_OSCAL_CONTINUOUS_ASSESSMENT.json','02_AI_SBOM_SPDX3.json',
               '03_ISO_42001_SOA_AND_READINESS.json'];
const saved = {status:'PARTIAL', last_organized_iso:'2026-12-23T06:15:00Z', scan_evidence:{files_seen:1},
  excluded_deliverables:['01_AI_SYSTEM_INVENTORY_AND_GDPR_ROPA.json','04_EU_AI_ACT_ANNEX_IV_DOSSIER.json'],
  binder_deliverables:files.map(filename=>({filename,bytes:12,sha256:'12345678'}))};
const worker = {worker_running:true,last_error:'OSError'};
const report = {integrity_ok:false, digests_ok:true, chain_binding_ok:false, clauses:[
  {framework:'ISO/IEC 42001',status:'SECTIONS_PRESENT'}, {framework:'GDPR',status:'NOT_IN_BINDER'},
  {framework:'OSCAL',status:'SECTIONS_MISSING'}, {framework:'Example',status:'UNPARSEABLE'}]};
let current = saved, offline = false, verify = 200, late, hold = false;
const requests = [];
const reply = (body,status=200) => ({status, json:async()=>structuredClone(body)});
window.fetch = async url => {
  requests.push(url);
  if (url.endsWith('/status')) return reply({organizer:current, worker},offline ? 503 : 200);
  if (url.endsWith('/verify-binder')) {
    if (hold) return new Promise(resolve=>{late=()=>resolve(reply(report));});
    return reply(report, verify);
  }
  if (url.includes('/deliverable?')) {
    const name = url.split('=')[1];
    return reply({id:name, title:name, text:'local sample',sha256_recorded:'12345678',
                  sha256_computed:'12345678',digest_matches_manifest:true});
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
    saved.binder_deliverables[0].sha256='87654321';
    document.dispatchEvent(new Event('visibilitychange'));
    await wait();
    check(!rows.rows.length && !id('island-artifact-well').textContent,'old report retained');
    await click(id('auditor-reverify'));
    check(rows.rows.length===4,'reverification failed');
    report.worm_chain={reason:'EMPTY_LEDGER'};
    report.project_review_draft=true;
    await click(id('auditor-reverify'));
    check(summary.textContent.includes('No ledger checkpoints') &&
      summary.textContent.includes('Frameworks have not been assessed') &&
      rows.textContent.includes('Draft sections present'),'draft verification wording');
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
    offline=true;
    await sync();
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
                BROWSER, "--headless=new", "--disable-background-networking", "--disable-extensions",
                "--no-first-run", "--disable-sync", "--no-default-browser-check",
                "--user-data-dir=" + str(Path(tmp) / "profile"), "--virtual-time-budget=3000",
                "--dump-dom", page.as_uri() + "?host=tauri",
            ], capture_output=True, text=True, timeout=45)
            self.assertEqual(result.returncode, 0)
            marker = re.search(r'<body[^>]* data-regression="([^"]+)"', result.stdout)
            self.assertIsNotNone(marker, "OS Layer fixture did not finish")
            self.assertEqual(marker[1], "pass")
