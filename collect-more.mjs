// Collects threats (CISA KEV, NVD, GitHub advisories), supplier outages and end-of-life dates,
// and keeps a daily history. Writes files into data/. Runs on GitHub Actions (Node 20+), no packages needed.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';

const DIR = new URL('./data/', import.meta.url);
mkdirSync(DIR, { recursive: true });
const feeds = JSON.parse(readFileSync(new URL('./feeds.json', import.meta.url), 'utf8'));
const rd = (n, d) => { try { return JSON.parse(readFileSync(new URL(n, DIR), 'utf8')); } catch { return d; } };
const wr = (n, v) => writeFileSync(new URL(n, DIR), JSON.stringify(v));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const DAY = 864e5, now = Date.now(), nowIso = new Date(now).toISOString();
const UA = 'Mozilla/5.0 (compatible; CyberWatchCollector/1.0)';

async function j(url, ms = 30000, headers = {}) {
  const ctl = new AbortController(); const t = setTimeout(() => ctl.abort(), ms);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { 'User-Agent': UA, Accept: 'application/json', ...headers } });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return await r.json();
  } finally { clearTimeout(t); }
}
async function pool(list, n, fn) {
  const out = new Array(list.length); let i = 0;
  await Promise.all(Array.from({ length: n }, async () => { while (i < list.length) { const k = i++; out[k] = await fn(list[k], k); } }));
  return out;
}

/* ---------------- threats ---------------- */
export function slimNvd(v) {
  const c = v.cve || {}; const m = c.metrics || {};
  const metrics = {};
  for (const key of ['cvssMetricV31', 'cvssMetricV40', 'cvssMetricV30', 'cvssMetricV2']) {
    const a = (m[key] || [])[0];
    if (a && a.cvssData) { metrics[key] = [{ cvssData: { baseScore: a.cvssData.baseScore, baseSeverity: a.cvssData.baseSeverity } }]; break; }
  }
  let cpe = null;
  outer: for (const cf of c.configurations || []) for (const n of cf.nodes || []) for (const cm of n.cpeMatch || []) { if (cm.criteria) { cpe = cm.criteria; break outer; } }
  return { cve: {
    id: c.id, published: c.published, vulnStatus: c.vulnStatus,
    descriptions: (c.descriptions || []).filter((d) => d.lang === 'en').slice(0, 1).map((d) => ({ lang: 'en', value: String(d.value || '').slice(0, 900) })),
    metrics,
    configurations: cpe ? [{ nodes: [{ cpeMatch: [{ criteria: cpe }] }] }] : [],
    references: (c.references || []).slice(0, 25).map((r) => ({ url: r.url, tags: r.tags || [] })),
  } };
}
const slimKev = (k) => ({ cveID: k.cveID, dateAdded: k.dateAdded, vendorProject: k.vendorProject, product: k.product, vulnerabilityName: k.vulnerabilityName, shortDescription: k.shortDescription, dueDate: k.dueDate, knownRansomwareCampaignUse: k.knownRansomwareCampaignUse, requiredAction: k.requiredAction, notes: k.notes });
const slimGh = (g) => ({ ghsa_id: g.ghsa_id, cve_id: g.cve_id, cvss: g.cvss ? { score: g.cvss.score } : null, severity: g.severity, published_at: g.published_at, summary: g.summary, html_url: g.html_url, vulnerabilities: (g.vulnerabilities || []).slice(0, 6).map((v) => ({ package: v.package, first_patched_version: v.first_patched_version })) });

async function threats() {
  const prev = rd('threats.json', {});
  const errs = {};
  const keep = (key, e) => { errs[key] = String(e && e.message ? e.message : e); console.log('  threats ' + key + ' failed: ' + errs[key] + ' (keeping previous)'); return prev[key] || []; };
  let kev, nvd, gh;
  try { const d = await j('https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json', 45000); const cut = now - 95 * DAY; kev = (d.vulnerabilities || []).filter((v) => new Date(v.dateAdded).getTime() >= cut).map(slimKev); } catch (e) { kev = keep('kev', e); }
  try {
    const iso = (d) => d.toISOString().slice(0, 23); const end = new Date(now), start = new Date(now - 14 * DAY); nvd = [];
    for (const sev of ['CRITICAL', 'HIGH']) {
      const d = await j('https://services.nvd.nist.gov/rest/json/cves/2.0?cvssV3Severity=' + sev + '&resultsPerPage=200&pubStartDate=' + iso(start) + '&pubEndDate=' + iso(end), 60000);
      nvd.push(...(d.vulnerabilities || []).map(slimNvd)); await sleep(7000);
    }
  } catch (e) { nvd = keep('nvd', e); }
  try {
    const d = await j('https://api.github.com/advisories?type=reviewed&sort=published&direction=desc&per_page=100', 30000); gh = (Array.isArray(d) ? d : []).map(slimGh);
  } catch (e) { gh = keep('gh', e); }

  // first-seen tracking, so the page can show what is new in the last 24 hours
  const seenFile = rd('seen.json', null); const boot = !seenFile; const seen = seenFile || {};
  const ids = new Set([...kev.map((k) => k.cveID), ...nvd.map((v) => v.cve.id), ...gh.map((g) => g.cve_id || g.ghsa_id)].filter(Boolean).map((s) => s.toUpperCase()));
  for (const id of ids) if (seen[id] === undefined) seen[id] = boot ? 0 : now;
  for (const id of Object.keys(seen)) if (!ids.has(id) && now - seen[id] > 60 * DAY) delete seen[id];
  const new24 = [...ids].filter((id) => seen[id] && now - seen[id] < DAY);
  wr('seen.json', seen);
  wr('threats.json', { generated: nowIso, errors: errs, kev, nvd, gh, new24 });
  console.log('threats: kev ' + kev.length + ', nvd ' + nvd.length + ', gh ' + gh.length + ', new in 24h ' + new24.length);
  return { kev, nvd, new24 };
}

/* ---------------- outages ---------------- */
async function outages() {
  const svc = {}, inc = [];
  await pool(feeds.outages || [], 8, async ([name, base, kind]) => {
    try {
      let list = [], ind = 'none', desc = '';
      if (kind === 'link') { svc[name] = { ind: 'link', desc: 'No live feed available. Open the status page to check.', url: base }; return; }
      if (kind === 'sp') {
        const [s, i] = await Promise.all([j(base + '/api/v2/summary.json', 20000), j(base + '/api/v2/incidents.json', 20000)]);
        ind = (s.status && s.status.indicator) || 'none'; desc = (s.status && s.status.description) || '';
        list = (i.incidents || []).map((x) => { const up = (x.incident_updates || [])[0]; return { svc: name, name: x.name, impact: x.impact || 'none', status: x.status, start: x.created_at, end: x.resolved_at, ongoing: !['resolved', 'postmortem', 'completed'].includes(x.status), url: x.shortlink || base, text: up ? String(up.body || '').slice(0, 300) : '', base }; });
      } else if (kind === 'slack') {
        const d = await j('https://slack-status.com/api/v2.0.0/current', 20000);
        list = (d.active_incidents || []).map((x) => ({ svc: name, name: x.title, impact: x.type === 'incident' ? 'major' : 'minor', status: x.status || 'active', start: x.date_created, end: null, ongoing: true, url: x.url || base, text: x.notes && x.notes[0] && x.notes[0].body ? String(x.notes[0].body).slice(0, 300) : '', base }));
        ind = d.status === 'ok' ? 'none' : (list.some((x) => x.impact === 'major') ? 'major' : 'minor'); desc = d.status === 'ok' ? 'All good' : 'Active incident';
      } else {
        const d = await j('https://status.cloud.google.com/incidents.json', 30000);
        list = (Array.isArray(d) ? d : []).map((x) => ({ svc: name, name: (x.service_name || 'Google Cloud') + ': ' + String(x.external_desc || '').slice(0, 140), impact: (x.status_impact === 'SERVICE_OUTAGE' || x.severity === 'high') ? 'major' : 'minor', status: x.end ? 'resolved' : (x.most_recent_update && x.most_recent_update.status ? String(x.most_recent_update.status).toLowerCase() : 'investigating'), start: x.begin, end: x.end || null, ongoing: !x.end, url: 'https://status.cloud.google.com/' + (x.uri || ''), text: x.most_recent_update ? String(x.most_recent_update.text || '').slice(0, 300) : '', base }));
        const lv = list.filter((x) => x.ongoing); ind = lv.some((x) => x.impact === 'major') ? 'major' : lv.length ? 'minor' : 'none'; desc = lv.length ? lv.length + ' ongoing' : 'No ongoing incidents';
      }
      svc[name] = { ind, desc, url: base };
      for (const x of list) if (x.start && (x.ongoing || now - new Date(x.start).getTime() <= 7 * DAY)) inc.push(x);
    } catch (e) { svc[name] = { ind: 'err', desc: 'Could not load', url: base }; }
  });
  const ok = Object.values(svc).filter((s) => s.ind !== 'err' && s.ind !== 'link').length;
  console.log('outages: ' + ok + ' live status pages read, ' + inc.length + ' incidents');
  if (!ok) { console.log('  no status page could be read, keeping the previous file'); return rd('outages.json', { svc: {}, inc: [] }); }
  const out = { generated: nowIso, svc, inc: inc.slice(0, 300) };
  wr('outages.json', out);
  return out;
}

export function mergeIncidents(old, inc, nowMs) {
  const key = (x) => x.svc + '|' + x.name + '|' + x.start;
  const m = new Map(old.map((x) => [key(x), x]));
  for (const x of inc) m.set(key(x), { svc: x.svc, name: x.name, impact: x.impact, start: x.start, end: x.end || null, ongoing: !!x.ongoing, url: x.url });
  return [...m.values()].filter((x) => nowMs - new Date(x.start).getTime() <= 400 * DAY).sort((a, b) => new Date(b.start) - new Date(a.start));
}

export function updateHistory(hist, day, rec) {
  const days = (hist.days || []).filter((d) => d.d !== day.d);
  const prev = (hist.days || []).find((d) => d.d === day.d);
  if (prev) day.live = Math.max(day.live, prev.live || 0);
  days.push(day); days.sort((a, b) => a.d.localeCompare(b.d));
  return { days: days.slice(-400) };
}

/* ---------------- end of life ---------------- */
function eolTake(r, grp, slug, out) {
  if (!r || !Array.isArray(r.releases)) return false;
  for (const x of r.releases) {
    const e = typeof x.eolFrom === 'string' ? x.eolFrom.slice(0, 10) : ''; if (!/^\d{4}-\d\d-\d\d$/.test(e)) continue;
    out.push({ s: slug, p: String(r.label || slug), g: grp, r: String(x.label || x.name || ''), e, x: typeof x.eoesFrom === 'string' ? x.eoesFrom.slice(0, 10) : '', l: x.latest && x.latest.name ? String(x.latest.name) : '' });
  }
  return true;
}
async function eol() {
  const cur = rd('eol.json', null);
  if (cur && cur.items && cur.items.length && now - cur.t < 12 * 3600e3) { console.log('eol: file is recent, not refreshed'); return; }
  const out = []; let ok = 0, fail = 0;
  await pool(feeds.eol || [], 6, async ([slug, grp]) => {
    try { const d = await j('https://endoflife.date/api/v1/products/' + slug, 20000); if (eolTake(d && d.result, grp, slug, out)) ok++; else fail++; } catch { fail++; }
  });
  console.log('eol: ' + ok + ' products ok, ' + fail + ' failed, ' + out.length + ' dates');
  if (!ok) return;
  const lo = now - 800 * DAY, hi = now + 6 * 365 * DAY;
  wr('eol.json', { t: now, generated: nowIso, n: ok, fail, items: out.filter((x) => { const v = new Date(x.e).getTime(); return v >= lo && v <= hi; }) });
}

/* ---------------- run ---------------- */
if (process.argv[1] && process.argv[1].endsWith('collect-more.mjs')) {
  const step = async (name, fn) => { try { return await fn(); } catch (e) { console.log(name + ' failed: ' + (e && e.message ? e.message : e)); } };
  const th = await step('threats', threats);
  const out = await step('outages', outages);
  await step('eol', eol);
  await step('history', async () => {
    const today = nowIso.slice(0, 10);
    if (out && out.inc) wr('incidents.json', mergeIncidents(rd('incidents.json', []), out.inc, now));
    const live = out && out.inc ? out.inc.filter((x) => x.ongoing).length : 0;
    const kevAdded = th ? th.kev.filter((k) => k.dateAdded === today).length : 0;
    const chPub = th ? th.nvd.filter((v) => String(v.cve.published || '').slice(0, 10) === today).length : 0;
    wr('history.json', updateHistory(rd('history.json', {}), { d: today, kev: kevAdded, ch: chPub, live, fresh: th ? th.new24.length : 0 }));
    console.log('history updated for ' + today);
  });
}
