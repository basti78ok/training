// Tägliches Update der Trainings-App, läuft in GitHub Actions (ohne Laptop).
// Holt Werte über die offizielle Garmin Connect Personal API, lässt Claude auswerten
// und schreibt alles verschlüsselt nach data.enc.json.
// Benötigte Secrets (Umgebungsvariablen): GARMIN_API_KEY, ANTHROPIC_API_KEY, TRAINING_KEY
// Gibt bewusst keine Gesundheitswerte im Log aus (das Log ist öffentlich).
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { webcrypto as wc } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const P = n => join(ROOT, n);
const te = new TextEncoder(), td = new TextDecoder();
const b64 = u => Buffer.from(u).toString('base64');
const unb64 = s => new Uint8Array(Buffer.from(s, 'base64'));
const RSA = { name: 'RSA-OAEP', hash: 'SHA-256' };
const GARMIN = 'https://personal.connectapi.garmin.com';
const MODEL = process.env.CLAUDE_MODEL || 'claude-sonnet-5-5';
const log = (...a) => console.log(...a);
function need(name) { const v = (process.env[name] || '').trim(); if (!v) { console.error(`Secret ${name} fehlt`); process.exit(1); } return v; }

/* ---------- Zeit (Europe/Berlin) ---------- */
function berlinParts(d = new Date()) {
  const f = new Intl.DateTimeFormat('en-CA', { timeZone: 'Europe/Berlin', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false });
  const o = Object.fromEntries(f.formatToParts(d).map(p => [p.type, p.value]));
  return { date: `${o.year}-${o.month}-${o.day}`, hour: +o.hour % 24, minute: +o.minute };
}
function berlinIso(d = new Date()) {
  const { date, hour, minute } = berlinParts(d);
  const utcH = d.getUTCHours(); let off = hour - utcH; if (off > 12) off -= 24; if (off < -12) off += 24;
  const sign = off >= 0 ? '+' : '-';
  return `${date}T${String(hour).padStart(2, '0')}:${String(minute).padStart(2, '0')}:00${sign}${String(Math.abs(off)).padStart(2, '0')}:00`;
}
const addDays = (s, n) => { const [y, m, d] = s.split('-').map(Number); const t = new Date(Date.UTC(y, m - 1, d + n)); return t.toISOString().slice(0, 10); };
const wdi = s => { const [y, m, d] = s.split('-').map(Number); return (new Date(Date.UTC(y, m - 1, d)).getUTCDay() + 6) % 7; };

/* ---------- Krypto ---------- */
async function privateKey(pw) {
  const box = JSON.parse(readFileSync(P('key.enc.json'), 'utf8'));
  const base = await wc.subtle.importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveKey']);
  const k = await wc.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64(box.salt), iterations: box.iter }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  const pk = await wc.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv) }, k, unb64(box.ct));
  return wc.subtle.importKey('pkcs8', pk, RSA, false, ['decrypt']);
}
async function open(box, pk) {
  const raw = await wc.subtle.decrypt(RSA, pk, unb64(box.k));
  const aes = await wc.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
  return JSON.parse(td.decode(await wc.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv) }, aes, unb64(box.ct))));
}
async function seal(obj) {
  const pub = await wc.subtle.importKey('jwk', JSON.parse(readFileSync(P('pub.json'), 'utf8')), RSA, false, ['encrypt']);
  const raw = wc.getRandomValues(new Uint8Array(32)), iv = wc.getRandomValues(new Uint8Array(12));
  const aes = await wc.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
  const ct = await wc.subtle.encrypt({ name: 'AES-GCM', iv }, aes, te.encode(JSON.stringify(obj)));
  return { v: 2, k: b64(new Uint8Array(await wc.subtle.encrypt(RSA, pub, raw))), iv: b64(iv), ct: b64(new Uint8Array(ct)), at: new Date().toISOString() };
}
function merge(data, d) {
  data.days ||= []; data.activities ||= []; data.status ||= {};
  for (const x of d.days || []) { if (!x?.date) continue; const i = data.days.findIndex(y => y.date === x.date); if (i < 0) data.days.push({ ...x }); else data.days[i] = { ...data.days[i], ...x }; }
  data.days.sort((a, b) => (a.date < b.date ? -1 : 1));
  for (const x of d.activities || []) { if (x?.id == null) continue; const id = String(x.id), i = data.activities.findIndex(y => String(y.id) === id); if (i < 0) data.activities.push({ ...x, id }); else data.activities[i] = { ...data.activities[i], ...x, id }; }
  data.activities.sort((a, b) => ((a.date + (a.time || '')) < (b.date + (b.time || '')) ? 1 : -1));
  for (const [k, v] of Object.entries(d.status || {})) { if (v === null) delete data.status[k]; else data.status[k] = v; }
  if (d.plan) data.plan = d.plan;
  return data;
}

/* ---------- Plan & Regeln ---------- */
function planned(data, ds) {
  const P = data.plan; if (!P) return null;
  if (P.special?.[ds]) return P.special[ds];
  const w = (P.weeks || []).find(x => x.s === addDays(ds, -wdi(ds))); if (!w) return null;
  return w[['mo', 'di', 'mi', 'do', 'fr', 'sa', 'so'][wdi(ds)]] || [];
}
function gate(data) {
  const m = Object.fromEntries((data.days || []).map(d => [d.date, d]));
  const ok = d => d && d.hrv != null && d.rhr != null && d.hrv >= 30 && d.rhr <= 60;
  const from = data.plan?.rules?.gateFrom || '2026-12-02';
  for (const d of data.days || []) if (d.date >= from && ok(d) && ok(m[addDays(d.date, -1)])) return d.date;
  return null;
}
function ruleReco(data, day, target) {
  const g = gate(data);
  let items = (planned(data, target) || []).map(s => (s.hard && !s.race && (!g || g > target)) ? { k: 'run', min: s.min >= 40 ? 40 : 30, t: `Lauf locker ${s.min >= 40 ? 40 : 30} min`, d: `Puls 135 bis 150. Statt ${s.t}, Freigabe fehlt noch.` } : s);
  let level = 'gruen', label = 'Wie geplant';
  if (day?.rhr >= 65) { level = 'rot'; label = 'Ruhetag'; items = []; }
  else if (day?.rhr >= 63) { level = 'gelb'; label = 'Nur locker'; items = items.map(s => s.hard ? { k: 'run', min: 30, t: 'Lauf locker 30 min', d: 'Puls 135 bis 150.' } : s); }
  return { level, label, title: items.length ? items.map(s => s.t).join(' + ') : 'Ruhetag', items, reason: day?.rhr != null ? `Nach den Regeln aus deinem Plan (Ruhepuls ${day.rhr}).` : 'Nach deinem Plan, Nachtwerte fehlen noch.' };
}

/* ---------- Garmin ---------- */
async function garminToken(key) {
  const r = await fetch(GARMIN + '/personalapitoken-service/personal-api/personal-api-key/token', { method: 'POST', headers: { Accept: '*/*', Authorization: `ApiKey ${key}` } });
  if (!r.ok) throw new Error(`Garmin-Schlüssel abgelehnt (HTTP ${r.status})`);
  return (await r.text()).trim();
}
async function garminGet(token, path) {
  const r = await fetch(GARMIN + path, { headers: { Accept: 'application/json', Authorization: `Bearer ${token}` } });
  if (!r.ok) throw new Error(`Garmin ${path.split('?')[0]} HTTP ${r.status}`);
  const t = await r.text(); return t ? JSON.parse(t) : null;
}
const asList = (x, ...keys) => { if (Array.isArray(x)) return x; for (const k of keys) if (Array.isArray(x?.[k])) return x[k]; return []; };
function dig(o, ...paths) { for (const p of paths) { let v = o; for (const k of p.split('.')) v = v?.[k]; if (v != null) return v; } return null; }
function mapActivity(x) {
  const t = x.activityType?.typeKey || '';
  const k = t.includes('running') ? 'run' : (t.includes('cycl') || t.includes('ride') || t.includes('biking')) ? 'bike' : t.includes('strength') ? 'strength' : t.includes('hiking') || t.includes('walking') ? 'hike' : 'other';
  const st = x.startTimeLocal || ''; const sp = x.averageSpeed || 0; const km = (x.distance || 0) / 1000;
  const o = { id: String(x.activityId), date: st.slice(0, 10), time: st.slice(11, 16), k, name: x.activityName || k, min: Math.round((x.duration || 0) / 6) / 10 };
  if (km > 0.05) o.km = Math.round(km * 100) / 100;
  if (x.averageHR) o.hr = Math.round(x.averageHR); if (x.maxHR) o.hrMax = Math.round(x.maxHR);
  if (k === 'run' && sp > 0) { const p = 1000 / sp; o.pace = `${Math.floor(p / 60)}:${String(Math.round(p % 60)).padStart(2, '0')}`; }
  if (k === 'bike' && sp > 0) o.speed = Math.round(sp * 36) / 10;
  if (k === 'bike' && x.avgPower) o.watts = Math.round(x.avgPower);
  if (x.aerobicTrainingEffect) o.te = Math.round(x.aerobicTrainingEffect * 10) / 10;
  if (x.activityTrainingLoad) o.load = Math.round(x.activityTrainingLoad);
  const short = { run: 'Lauf', bike: 'Rad', strength: 'Kraft', hike: 'Wandern' }[k];
  if (short) o.short = short + ((k === 'run' || k === 'bike') && km > 1 ? ` ${Math.round(km)} km` : '');
  return o;
}

/* ---------- Claude ---------- */
async function askClaude(key, ctx) {
  const prompt = `Du bist der Lauf- und Radtrainer eines 22-jährigen Hobbysportlers. Werte die neuen Einheiten aus und gib die Empfehlung für den Zieltag.
Regeln: Grundlage ist der Plan des Zieltags. Danach gelten die Regeln im Kontext (Freigabe harter Einheiten, Ruhepuls-Regel). Zusätzlich vorsichtig, wenn die Nacht klar schlecht war (Schlafscore < 60, HRV deutlich unter hrvLow, Body-Battery-Höchstwert < 35). Höchstens eine harte Einheit pro Woche. Ausgefallene Einheiten werden nicht nachgeholt. Keine Diagnosen; bei Krankheitszeichen Pause.
Analyse je Einheit 3 bis 5 Sätze: was geplant war, was gemacht wurde, ob der Puls im Zielbereich lag (Lauf Zone 2 = 135–150, Rad etwa 125–145, Schwelle 5:35–5:45/km), Vergleich mit ähnlichen früheren Einheiten, ein konkreter Hinweis.
Schreibe Deutsch, per du, direkt, mit Zahlen, ohne Floskeln. Antworte NUR mit JSON:
{"analysen":[{"id":"<id>","text":"..."}],"empfehlung":{"level":"gruen"|"gelb"|"rot","label":"2–4 Wörter","title":"kurz","items":[{"k":"run"|"bike"|"strength"|"rest","min":Zahl,"t":"Titel","d":"Ablauf und Pulsbereich"}],"reason":"2–4 Sätze mit den Zahlen"},"zusammenfassung":"2–3 Sätze zum Stand: Erholung, Trend HRV/Ruhepuls, nächster Kontrollpunkt","vdot":null oder {"wert":Zahl,"quelle":"Wettkampf/Test, Datum, Zeit"}}
vdot nur setzen, wenn eine neue Einheit ein Wettkampf oder der 5-km-Test war.

KONTEXT:
${JSON.stringify(ctx)}`;
  const r = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': key, 'anthropic-version': '2023-06-01' }, body: JSON.stringify({ model: MODEL, max_tokens: 3000, messages: [{ role: 'user', content: prompt }] }) });
  if (!r.ok) throw new Error(`Claude API HTTP ${r.status}`);
  const j = await r.json(); const txt = (j.content || []).filter(c => c.type === 'text').map(c => c.text).join('');
  return JSON.parse(txt.slice(txt.indexOf('{'), txt.lastIndexOf('}') + 1));
}

/* ---------- Ablauf ---------- */
const now = new Date(), { date: H, hour } = berlinParts(now);
const morning = hour < 14, target = morning ? H : addDays(H, 1);
const label = process.env.RUN_EVENT === 'workflow_dispatch' ? 'manuell' : (morning ? 'morgens' : 'abends');
const errors = [];

const pw = need('TRAINING_KEY'), gkey = need('GARMIN_API_KEY'), akey = need('ANTHROPIC_API_KEY');
// Tippvarianten vom Handy abfangen (Großschreibung, lange Striche, Leerzeichen)
const norm = s => s.toLowerCase().replace(/[\u2010-\u2015\u2212]/g, '-').replace(/[`'"„“”‚‘’\s]/g, '');
const found = (norm(pw).match(/[a-zäöüß]+(?:-[a-zäöüß]+){3,}-\d{2,4}/) || [])[0];
const variants = [...new Set([pw, pw.toLowerCase(), pw.replace(/[\u2010-\u2015\u2212]/g, '-'), pw.replace(/\s+/g, ''), norm(pw), found].filter(Boolean))];
let pk = null;
for (const v of variants) { try { pk = await privateKey(v); break; } catch { /* nächste Variante */ } }
if (!pk) { console.error(`TRAINING_KEY passt nicht zum App-Passwort. Hinweise: Großbuchstaben ${/[A-ZÄÖÜ]/.test(pw) ? 'ja' : 'nein'}, Leerzeichen ${/\s/.test(pw) ? 'ja' : 'nein'}, Anführungszeichen ${/[`'"„“”]/.test(pw) ? 'ja' : 'nein'}, Passwort-Muster erkannt ${found ? 'ja' : 'nein'}.`); process.exit(1); }
const data = await open(JSON.parse(readFileSync(P('data.enc.json'), 'utf8')), pk);
if (existsSync(P('updates.ndjson'))) for (const line of readFileSync(P('updates.ndjson'), 'utf8').split('\n')) if (line.trim()) merge(data, await open(JSON.parse(line), pk));
log(`Stand geladen: ${data.days.length} Tage, ${data.activities.length} Einheiten`);

const delta = { days: [], activities: [], status: {} };
let newActs = [];
try {
  const token = await garminToken(gkey);
  const d0 = addDays(H, -3);
  const hrv = asList(await garminGet(token, `/hrv-service/hrv/daily/${d0}/${H}`), 'hrvSummaries');
  const sums = asList(await garminGet(token, `/usersummary-service/v2/dailysummaries?startDate=${d0}&endDate=${H}`), 'data');
  let sleeps = [];
  try { sleeps = asList(await garminGet(token, `/sleep-service/sleep/dailySleepSummariesByDate?startDate=${d0}&endDate=${H}`), 'dailySleepSummaries', 'data', 'sleepSummaries'); } catch (e) { errors.push('Schlaf: ' + e.message); }
  const byDate = {};
  const day = ds => (byDate[ds] ||= { date: ds });
  for (const x of hrv) { const ds = x.calendarDate; if (!ds) continue; Object.assign(day(ds), { hrv: x.lastNightAvg ?? null, hrv7: x.weeklyAvg ?? null, hrvStatus: x.status ?? null, hrvLow: x.baseline?.balancedLow ?? null, hrvHigh: x.baseline?.balancedUpper ?? null }); }
  for (const x of sums) { const ds = x.calendarDate; if (!ds) continue; const o = day(ds); const rhr = x.heartRate?.restingValue, bb = x.bodyBattery?.maxValue, st = x.stress?.avgLevel; if (rhr != null) o.rhr = rhr; if (bb != null) o.bbMax = bb; if (st != null) o.stress = st; }
  for (const x of sleeps) { const ds = dig(x, 'calendarDate', 'dailySleepDTO.calendarDate'); if (!ds) continue; const sc = dig(x, 'sleepScores.overall.value', 'dailySleepDTO.sleepScores.overall.value', 'sleepScore'); const sec = dig(x, 'sleepTimeSeconds', 'dailySleepDTO.sleepTimeSeconds'); const o = day(ds); if (sc != null) o.sleepScore = sc; if (sec) o.sleepH = Math.round(sec / 36) / 100; }
  for (const o of Object.values(byDate)) { for (const k of Object.keys(o)) if (o[k] == null) delete o[k]; delta.days.push(o); }
  const since = addDays(data.activities[0]?.date || addDays(H, -7), -1);
  const acts = asList(await garminGet(token, `/activitylist-service/activities/search/activities?start=0&limit=20&startDate=${since}&endDate=${H}`), 'activityList', 'activities');
  const known = new Set(data.activities.map(a => String(a.id)));
  newActs = acts.map(mapActivity).filter(a => a.date && !known.has(a.id) && !(a.k === 'other' && !a.km));
  log(`Garmin: ${delta.days.length} Tage, ${newActs.length} neue Einheiten`);
} catch (e) { errors.push('Garmin: ' + e.message); log('Garmin-Fehler: ' + e.message); }

merge(data, { days: delta.days, activities: newActs });
const today = data.days.find(d => d.date === H);

// Kennzahlen ohne Claude
for (const a of newActs) {
  if (a.k === 'run' && a.hr >= 135 && a.hr <= 152 && a.pace && (a.km || 0) >= 3) { delta.status.z2pace = a.pace; delta.status.z2paceNote = `Letzter lockerer Lauf (${a.date.slice(8, 10)}.${a.date.slice(5, 7)}.): ${a.pace}/km bei Ø-Puls ${a.hr}.`; }
  if (a.k === 'bike' && (a.km || 0) > (data.status.longestRideKm || 0) && !/zwift|virtual|rolle/i.test(a.name)) { delta.status.longestRideKm = a.km; delta.status.longestRideDate = a.date; }
}

// Claude-Auswertung
let reco = null;
try {
  const ctx = {
    heute: H, modus: morning ? 'morgens' : 'abends', zielTag: target,
    planZieltag: planned(data, target), planWoche: Array.from({ length: 10 }, (_, i) => addDays(H, i - 3)).map(ds => ({ datum: ds, geplant: (planned(data, ds) || []).map(s => s.t) })),
    regeln: data.plan?.rules?.text || [], zonen: data.plan?.rules?.zones || '', freigabeHarteEinheiten: gate(data) ? 'erreicht am ' + gate(data) : 'noch nicht erreicht',
    ziele: (data.plan?.goals || []).map(g => ({ name: g.name, datum: g.date, ziel: g.target })),
    status: { vdot: data.status.vdot, vdotQuelle: data.status.vdotSource, z2pace: data.status.z2pace, laengsteFahrtKm: data.status.longestRideKm },
    nachtwerte: data.days.filter(d => d.date <= H).slice(-14).map(({ reco: _r, ...d }) => d),
    neueEinheiten: newActs.map(a => ({ ...a, geplantAnDemTag: (planned(data, a.date) || []).map(s => s.t) })),
    fruehereEinheiten: data.activities.filter(a => !newActs.some(n => n.id === a.id)).slice(0, 12).map(({ analysis: _x, ...a }) => a),
    nachtwerteVonHeuteFehlen: !today || today.rhr == null,
  };
  const res = await askClaude(akey, ctx);
  for (const x of res.analysen || []) { const a = newActs.find(n => n.id === String(x.id)); if (a && x.text) a.analysis = String(x.text); }
  if (res.empfehlung?.items) reco = res.empfehlung;
  if (res.zusammenfassung) delta.status.summary = String(res.zusammenfassung);
  if (res.vdot?.wert) { delta.status.vdot = Number(res.vdot.wert); delta.status.vdotSource = String(res.vdot.quelle || ''); }
  log(`Claude: ${(res.analysen || []).length} Analysen, Empfehlung ${reco ? 'ja' : 'nein'}`);
} catch (e) { errors.push('Claude: ' + e.message); log('Claude-Fehler: ' + e.message); }

if (!reco) reco = ruleReco(data, morning ? today : data.days.find(d => d.date === H), target);
reco = { ...reco, at: berlinIso(now), by: 'Claude' };
if (!morning) { reco.preview = true; reco.reason = (reco.reason || '') + ' Vorschau, wird morgen früh mit den Nachtwerten bestätigt.'; }
const recoDay = { date: target, reco };
const keepToday = !morning && data.days.find(d => d.date === H)?.reco;
merge(data, { days: [recoDay], activities: newActs, status: { ...delta.status, updatedAt: berlinIso(now), lastRun: label, lastError: errors.length ? errors.join(' | ') : null } });
if (keepToday) merge(data, { days: [{ date: H, reco: keepToday }] });

writeFileSync(P('data.enc.json'), JSON.stringify(await seal(data)));
writeFileSync(P('updates.ndjson'), '');
log(`Fertig (${label}). Fehler: ${errors.length}`);
if (errors.length && errors.every(e => e.startsWith('Garmin'))) process.exitCode = 0;
