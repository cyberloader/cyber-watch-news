// Collects the news feeds listed in feeds.json and writes data/news-<view>.json
// Runs on GitHub Actions (Node 20+). Needs: npm install fast-xml-parser
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { XMLParser } from 'fast-xml-parser';

const feeds = JSON.parse(readFileSync(new URL('./feeds.json', import.meta.url), 'utf8'));
const parser = new XMLParser({ ignoreAttributes: false, attributeNamePrefix: '@_', textNodeName: '#text', processEntities: true, htmlEntities: true });
const UA = 'Mozilla/5.0 (compatible; CyberWatchCollector/1.0; +https://github.com)';

const arr = (v) => (v === undefined || v === null ? [] : Array.isArray(v) ? v : [v]);
const txt = (v) => {
  if (v === undefined || v === null) return '';
  if (typeof v === 'object') return txt(v['#text'] !== undefined ? v['#text'] : '');
  return String(v);
};
const ENT = { nbsp: ' ', amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", '#39': "'", '#8217': '’', '#8216': '‘', '#8220': '“', '#8221': '”', '#8211': '–', '#8212': '—', '#038': '&' };
const plain = (s) => txt(s)
  .replace(/<[^>]*>/g, ' ')
  .replace(/&(#?\w+);/g, (m, e) => (ENT[e] !== undefined ? ENT[e] : /^#\d+$/.test(e) ? String.fromCodePoint(+e.slice(1)) : m))
  .replace(/\s+/g, ' ')
  .replace(/\s*The post .{0,200} appeared first on .{0,100}$/i, '')
  .trim();

function linkOf(n) {
  const l = n.link;
  if (typeof l === 'string') return l.trim();
  const ls = arr(l);
  const alt = ls.find((x) => x && typeof x === 'object' && (!x['@_rel'] || x['@_rel'] === 'alternate') && x['@_href']);
  if (alt) return String(alt['@_href']);
  const any = ls.find((x) => x && typeof x === 'object' && x['@_href']);
  if (any) return String(any['@_href']);
  const t = ls.map(txt).find((x) => /^https?:/.test(x.trim()));
  return t ? t.trim() : '';
}

function parseFeed(xml) {
  const d = parser.parse(xml);
  let nodes = [];
  if (d.rss) nodes = arr(d.rss.channel && d.rss.channel.item);
  else if (d.feed) nodes = arr(d.feed.entry);
  else if (d['rdf:RDF']) nodes = arr(d['rdf:RDF'].item);
  else throw new Error('not a feed');
  return nodes.slice(0, 40).map((n) => {
    let link = linkOf(n);
    const bm = link.match(/bing\.com\/news\/apiclick.*[?&]url=([^&]+)/);
    if (bm) { try { link = decodeURIComponent(bm[1]); } catch { /* keep */ } }
    const date = txt(n.pubDate) || txt(n.published) || txt(n.updated) || txt(n['dc:date']);
    return { title: plain(n.title), link, ts: Date.parse(date) || 0, desc: plain(n.description || n.summary || n.content || n['content:encoded']).slice(0, 280) };
  });
}

async function get(url) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 25000);
    try {
      const r = await fetch(url, { signal: ctl.signal, headers: { 'User-Agent': UA, Accept: 'application/rss+xml, application/atom+xml, application/xml, text/xml, */*' }, redirect: 'follow' });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return await r.text();
    } catch (e) {
      if (attempt) throw e;
      await new Promise((res) => setTimeout(res, 2000));
    } finally { clearTimeout(t); }
  }
}

async function one([name, url, uks, kw]) {
  try {
    const body = await get(url);
    const items = parseFeed(body);
    const re = kw ? new RegExp(kw, 'i') : null;
    const kept = items.filter((i) => i.title && /^https?:\/\//.test(i.link) && (!re || re.test(i.title + ' ' + i.desc)));
    if (!kept.length) console.log('  empty: ' + name + ' | parsed ' + items.length + ' items, kept 0 | reply started: ' + body.slice(0, 160).replace(/\s+/g, ' '));
    return { name, ok: true, uks, items: kept };
  } catch (e) {
    return { name, ok: false, uks, err: String(e && e.message ? e.message : e).slice(0, 120), items: [] };
  }
}

async function pool(list, n) {
  const out = new Array(list.length); let i = 0;
  await Promise.all(Array.from({ length: n }, async () => { while (i < list.length) { const k = i++; out[k] = await one(list[k]); } }));
  return out;
}

mkdirSync(new URL('./data/', import.meta.url), { recursive: true });
const generated = new Date().toISOString();
for (const k of Object.keys(feeds)) {
  const res = await pool(feeds[k], 6);
  const good = res.filter((r) => r.ok).length;
  console.log(k + ': ' + good + '/' + res.length + ' feeds ok');
  for (const r of res) if (!r.ok) console.log('  failed: ' + r.name + ' (' + r.err + ')');
  // If every feed failed (e.g. a network blip), keep the previous file instead of overwriting it with nothing.
  if (!good) { console.log('  nothing fetched for ' + k + ', keeping the previous file'); continue; }
  writeFileSync(new URL('./data/news-' + k + '.json', import.meta.url), JSON.stringify({ generated, feeds: res }));
}
