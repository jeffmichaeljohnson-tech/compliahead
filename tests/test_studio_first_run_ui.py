"""Layout and first-visit behavior in a disposable browser using synthetic data."""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

STATIC = Path(__file__).resolve().parents[1] / "apps/command_center/static"
MAC_CHROME = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
BROWSER = str(MAC_CHROME) if MAC_CHROME.is_file() else shutil.which("chromium") or shutil.which("google-chrome")

MOCK = """
const seen = [], checked = [];
const scope = {mode: 'all_files', selected_folders: []};
const organizer = {status:'SCAN_COMPLETE', scan_scope:scope, last_organized_iso:'2026-12-23T06:17:36Z',
  scan_evidence: {files_seen:0,text_files_read:0,source_file_count:0,media_count:0,policy_count:0,
    unreadable_count:0,oversized_count:0,control_count:0,verified_count:0},
  binder_deliverables: [{filename:'03_report.json',title:'Control report',standard:'Review only'}],
  staged_fixes: ['PRIVACY_AI_DISCLOSURE_SYNC.md', 'A'.repeat(150)+'.html'].map((filename,i) =>
    ({fix_id:'draft'+i, filename, standard:'Sample', title:'Review a suggested change'}))};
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
    result = {title:fix, standard:'Example', fix_id:fix, staged_sha256:'sample', unified_diff:fix};
  }
  if (url === '/api/autopilot/scan-now') {
    const body = JSON.parse(init.body);
    seen.push(body);
    Object.assign(model,{organizer,can_start_scan:false,ok:true,state_markets:{...market,...body.state_markets,revision:1}});
  }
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
    organizer.local_review_sources = {privacy:[ref, '<img src=x>']};
    await window.CompliAheadOnboarding.refreshStatus();
    check(panel.textContent.includes('1 to review') && panel.textContent.includes(prompt.action)
      && panel.textContent.includes(ref) && !panel.querySelector('img'),'Review evidence missing');
    check(within(panel.querySelector('bdi'),panel) && panel.scrollWidth<=panel.clientWidth+1,'Source reference overflow');
    organizer.scan_evidence.project_checks = [null];
    await window.CompliAheadOnboarding.refreshStatus();
    check(panel.textContent.includes('unavailable') && !panel.textContent.includes(ref),'Malformed report');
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
    html = (STATIC / "index.html").read_text()
    css = "\n".join((STATIC / name).read_text() for name in re.findall(r'href="/static/([\w.-]+\.css)', html))
    html = re.sub(r'<link [^>]+>|<script[^>]*>.*?</script>', '', html, flags=re.S)
    html = html.replace("</head>", "<style>" + css + "</style></head>")
    html = html.replace('id="studio-start"', 'id="studio-start" hidden')
    html = html.replace('id="studio-session" hidden', 'id="studio-session"')
    script = MOCK + "\n" + (STATIC / "onboarding.js").read_text() + "\n" + (STATIC / "organizer_detail.js").read_text() + "\n" + EXERCISE
    return html.replace("</body>", "<script>" + script + "</script></body>")


@unittest.skipUnless(BROWSER, "Chromium or Google Chrome required for layout checks")
class StudioUI(unittest.TestCase):
    def test_auditor_drops_previous_results_and_ignores_late_reads(self):
        html = re.sub(r'<link [^>]+>|<script[^>]*>.*?</script>', '', (STATIC / "auditor.html").read_text(), flags=re.S)
        script = (STATIC / "auditor.js").read_text() + """
const id = name => document.getElementById(name);
const tick = () => new Promise(resolve => setTimeout(resolve, 15));
const report = {integrity_ok:true, digests_ok:true, chain_binding_ok:true, conformity:"sample verdict"};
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
  status=200; report.integrity_ok=false; report.chain_binding_ok=false;
  choose(good); button.click(); await tick();
  const message=id("auditor-integrity").textContent.toLowerCase();
  if(message.includes("match") && message.includes("ledger") &&
     !id("auditor-integrity").classList.contains("badge-success")) document.body.dataset.verdict="pass";
})();
"""
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "audit.html"
            page.write_text(html.replace("</body>", "<script>" + script + "</script></body>"), encoding="utf-8")
            result = subprocess.run([
                BROWSER, "--headless=new", "--disable-background-networking", "--disable-extensions",
                "--no-first-run", "--disable-sync", "--no-default-browser-check",
                "--user-data-dir=" + str(Path(tmp) / "profile"), "--virtual-time-budget=2500",
                "--dump-dom", page.as_uri(),
            ], capture_output=True, text=True, timeout=45)
            self.assertEqual(result.returncode, 0)
            self.assertTrue(re.search(r'<body[^>]*data-verdict="pass"', result.stdout), "Auditor display failed")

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
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "recovery.html"
            page.write_text(fixture().replace(EXERCISE, exercise), encoding="utf-8")
            result = subprocess.run([
                BROWSER, "--headless=new", "--disable-background-networking", "--disable-extensions",
                "--no-first-run", "--disable-sync", "--no-default-browser-check",
                "--user-data-dir=" + str(Path(tmp) / "profile"),
                "--virtual-time-budget=2500", "--dump-dom", page.as_uri() + "?view=organizer",
            ], capture_output=True, text=True, timeout=45)
            self.assertEqual(result.returncode, 0)
            self.assertTrue(re.search(r'<body[^>]*data-recovery="pass"', result.stdout), "Recovery UI did not finish")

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
                        f'<iframe width="{width}" height="920" src="example.html?tab=shields"></iframe></body>')
                    result = subprocess.run([
                        BROWSER, "--headless=new", "--disable-background-networking", "--disable-extensions",
                        "--no-first-run", "--disable-sync", "--no-default-browser-check",
                        "--user-data-dir=" + str(Path(tmp) / str(width)), f"--window-size={width},960",
                        "--virtual-time-budget=2500", "--dump-dom", wrapper.as_uri(),
                    ], capture_output=True, text=True, timeout=45)
                    self.assertEqual(result.returncode, 0)
                    marker = re.search(r'<body[^>]* data-result="([^"]+)"', result.stdout)
                    self.assertIsNotNone(marker, "Fixture did not finish")
                    self.assertEqual(marker[1], f"pass-{width}")

    def test_worker_status_requires_observation_and_uses_scan_count(self):
        html = re.sub(r'<link [^>]+>|<script[^>]*>.*?</script>', '', (STATIC / "os_layer.html").read_text(), flags=re.S)
        mock = """
const mode = location.search.slice(1);
const status = {
  worker: {worker_running: mode === 'running', last_error: mode === 'failed' ? 'example' : ''},
  organizer: {status: 'SCAN_COMPLETE', binder_deliverables: [{filename: '01_record.md'}],
    scan_evidence: mode === 'legacy' ? undefined : {files_seen: 7}}
};
window.fetch = async url => new Response(JSON.stringify(url === '/api/autopilot/status' ? status : {}),
    {status: mode === 'offline' ? 503 : 200});
"""
        with tempfile.TemporaryDirectory() as tmp:
            script = mock + (STATIC / "os_layer.js").read_text()
            page = Path(tmp) / "status.html"
            page.write_text(html.replace("</body>", "<script>" + script + "</script></body>"), encoding="utf-8")
            for mode, title, count in (("running", "Monitoring active", "7"),
                                       ("idle", "Studio worker inactive", "7"),
                                       ("legacy", "Studio worker inactive", "--"),
                                       ("failed", "Background monitoring failed", "7"),
                                       ("offline", "Worker status unavailable", "--")):
                with self.subTest(mode=mode):
                    result = subprocess.run([
                        BROWSER, "--headless=new", "--disable-background-networking", "--disable-extensions",
                        "--no-first-run", "--disable-sync", "--no-default-browser-check",
                        "--user-data-dir=" + str(Path(tmp) / "profile"),
                        "--virtual-time-budget=1500", "--dump-dom", page.as_uri() + "?" + mode,
                    ], capture_output=True, text=True, timeout=45)
                    self.assertEqual(result.returncode, 0)
                    for field, expected in (("guardian-title", title), ("telemetry-sources", count)):
                        value = re.search(f'id="{field}">([^<]+)<', result.stdout)
                        self.assertIsNotNone(value)
                        self.assertEqual(value[1], expected)
