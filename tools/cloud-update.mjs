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
  // Intensitätsprofil aus den Zonen- und Leistungsdaten (nicht aus dem Namen)
  const zones = (pre, n) => { const v = Array.from({ length: n }, (_, i) => x[`${pre}${i + 1}`] || 0); const s = v.reduce((a, b) => a + b, 0); return s > 0 ? v.map(t => Math.round(t / s * 100)) : null; };
  const prof = {};
  const hz = zones('hrTimeInZone_', 5); if (hz) prof.hrZones = hz;
  if (k === 'bike') {
    const pz = zones('powerTimeInZone_', 7); if (pz) prof.powerZones = pz;
    if (x.normPower) prof.np = Math.round(x.normPower);
    if (x.normPower && x.avgPower) prof.vi = Math.round(x.normPower / x.avgPower * 100) / 100;
    for (const s of ['60', '300', '1200']) if (x['maxAvgPower_' + s]) prof['best' + s + 's'] = Math.round(x['maxAvgPower_' + s]);
    if (x.maxPower) prof.maxPower = Math.round(x.maxPower);
    if (x.averageBikingCadenceInRevPerMinute) prof.cadence = Math.round(x.averageBikingCadenceInRevPerMinute);
  }
  if (k === 'run' && x.averageRunningCadenceInStepsPerMinute) prof.cadence = Math.round(x.averageRunningCadenceInStepsPerMinute);
  if (x.anaerobicTrainingEffect != null) prof.anaerobicTE = Math.round(x.anaerobicTrainingEffect * 10) / 10;
  if (x.lapCount) prof.laps = x.lapCount;
  if (x.trainingEffectLabel) prof.teLabel = x.trainingEffectLabel;
  if (Array.isArray(x.splitSummaries) && x.splitSummaries.length) prof.splits = x.splitSummaries.slice(0, 12).map(s => ({ typ: s.splitType, n: s.noOfSplits, min: s.duration ? Math.round(s.duration / 6) / 10 : undefined, hr: s.averageHR ? Math.round(s.averageHR) : undefined, w: s.averagePower ? Math.round(s.averagePower) : undefined }));
  if (hz || prof.powerZones) {
    const hrHi = hz ? hz[3] + hz[4] : 0, pHi = prof.powerZones ? prof.powerZones.slice(3).reduce((a, b) => a + b, 0) : 0;
    prof.charakter = (prof.vi >= 1.1 || pHi >= 15 || hrHi >= 15 || prof.anaerobicTE >= 1.5) ? 'Intervalle oder viele Wechsel' : ((prof.vi == null || prof.vi < 1.06) && pHi < 10 && hrHi < 5) ? 'gleichmäßig' : 'gemischt';
  }
  if (Object.keys(prof).length) o.profile = prof;
  const short = { run: 'Lauf', bike: 'Rad', strength: 'Kraft', hike: 'Wandern' }[k];
  if (short) o.short = short + ((k === 'run' || k === 'bike') && km > 1 ? ` ${Math.round(km)} km` : '');
  return o;
}

/* ---------- Claude ---------- */
async function askClaude(key, ctx) {
  const prompt = `Du bist der Lauf- und Radtrainer eines 22-jährigen Hobbysportlers. Werte die neuen Einheiten aus und gib die Empfehlung für den Zieltag.
Regeln: Grundlage ist der Plan des Zieltags. Danach gelten die Regeln im Kontext (Freigabe harter Einheiten, Ruhepuls-Regel). Zusätzlich vorsichtig, wenn die Nacht klar schlecht war (Schlafscore < 60, HRV deutlich unter hrvLow, Body-Battery-Höchstwert < 35). Höchstens eine harte Einheit pro Woche. Ausgefallene Einheiten werden nicht nachgeholt. Keine Diagnosen; bei Krankheitszeichen Pause.
Analyse je Einheit 3 bis 5 Sätze: was geplant war, was gemacht wurde, ob der Puls im Zielbereich lag (Lauf Zone 2 = 135–150, Rad etwa 125–145, Schwelle 5:35–5:45/km), Vergleich mit ähnlichen früheren Einheiten, ein konkreter Hinweis.
Gehe logisch und datengestützt vor:
- Die Intensität beurteilst du nur anhand von "profile": Zeit in Pulszonen und Wattzonen in Prozent, vi (Normalized Power geteilt durch Durchschnittsleistung), Bestwerte über 1, 5 und 20 Minuten, anaerober Trainingseffekt, Runden und Intervall-Abschnitte (splits). "charakter" ist eine Vorab-Einschätzung aus diesen Zahlen.
- Der Name einer Einheit ist kein Beleg für ihren Inhalt. Zwift-Namen sind oft nur Strecken- oder Workout-Namen. Sprich nur von Intervallen, wenn die Daten sie zeigen (zum Beispiel vi ab 1,10, deutlich Zeit in Zone 4 und höher, 5-Minuten-Bestwert klar über dem Schnitt). Widersprechen sich Name und Daten, sag kurz, dass die Daten eine gleichmäßige Fahrt zeigen.
- Vergleiche mit dem Plan des Tages: was gemacht wurde, was fehlt, was zusätzlich war. Krafttraining ohne Aufzeichnung gilt als "nicht aufgezeichnet", nicht als ausgefallen.
- Nachrichten des Sportlers (feedbackNeu, feedbackFrueher) haben Vorrang vor deiner Deutung der Daten. Es können Korrekturen sein (falsche Auswertung, Einheit nicht gemacht oder nicht aufgezeichnet), Änderungswünsche, Hinweise oder Fragen. Bezieht sich eine Nachricht auf eine Einheit oder den Tag, korrigiere Analyse, Tagesbilanz und Empfehlung entsprechend und erwähne die Korrektur kurz.
- Beantworte jede Nachricht in feedbackNeu in "antworten" (nr = Position in feedbackNeu, ab 1) mit 1 bis 4 Sätzen: Frage beantworten, Korrektur bestätigen, Änderung bestätigen oder begründet ablehnen. Hat die App schon sofort geantwortet (sofort) und stimmt das, gib diese Antwort unverändert zurück. Zeigen die Daten etwas anderes, korrigiere sie und sag das.
- Änderungswünsche setzt du nur um, wenn sie zu Regeln und Erholung passen. Für den Zieltag änderst du "empfehlung" und setzt dort "nachRueckmeldung": true. Für andere Tage von heute bis 7 Tage voraus nutzt du "tagesAenderungen". Steht in "bisherigeEmpfehlungZieltag" eine Empfehlung mit src "feedback", wurde sie mit dem Sportler abgestimmt: behalte sie, außer die Nachtwerte sprechen dagegen, und setze dann "nachRueckmeldung": true.
Schreibe Deutsch, per du, direkt, mit Zahlen, ohne Floskeln. Antworte NUR mit JSON:
{"tagesbilanz":null,"analysen":[{"id":"<id>","text":"..."}],"empfehlung":{"level":"gruen"|"gelb"|"rot","label":"2–4 Wörter","title":"kurz","items":[{"k":"run"|"bike"|"strength"|"rest","min":Zahl,"t":"Titel","d":"Ablauf und Pulsbereich"}],"reason":"2–4 Sätze mit den Zahlen"},"zusammenfassung":"2–3 Sätze zum Stand: Erholung, Trend HRV/Ruhepuls, nächster Kontrollpunkt","vdot":null oder {"wert":Zahl,"quelle":"Wettkampf/Test, Datum, Zeit"},"antworten":[{"nr":1,"text":"..."}],"tagesAenderungen":[]}
"tagesAenderungen": nur wenn eine Nachricht das verlangt, sonst leer: [{"datum":"JJJJ-MM-TT","empfehlung":{gleiches Format wie "empfehlung"}}].
"tagesbilanz" (nur wenn im Kontext "bilanzTag" gesetzt ist und an dem Tag trainiert wurde, laut Daten oder laut Nachricht; läuft der Tag noch und wurde noch nichts trainiert: null): {"datum":"<bilanzTag>","status":"wie_geplant"|"anders"|"mehr"|"weniger"|"teilweise"|"ausgefallen","title":"kurz, zum Beispiel Erledigt: Rad 81 min locker","text":"2 bis 3 Sätze: gemacht gegenüber geplant, Einordnung nach den Daten, was das für morgen heißt"}. "teilweise" heißt: ein Teil ist erledigt, der Rest des Tages steht noch aus; nenne den Rest im Text.
"analysen" enthält einen Eintrag für jede Einheit in "einheitenZurAuswertung".
vdot nur setzen, wenn eine neue Einheit ein Wettkampf oder der 5-km-Test war.

KONTEXT:
${JSON.stringify(ctx)}`;
  const r = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': key, 'anthropic-version': '2023-06-01' }, body: JSON.stringify({ model: MODEL, max_tokens: 4000, messages: [{ role: 'user', content: prompt }] }) });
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

// Neue Nachrichten aus der App (verschlüsselt als Workflow-Eingabe)
let fbNews = [];
const fbRaw = (process.env.FEEDBACK || '').trim();
data.feedback ||= [];
if (fbRaw) {
  try {
    const box = JSON.parse(fbRaw.startsWith('{') ? fbRaw : Buffer.from(fbRaw, 'base64').toString('utf8')); const f = await open(box, pk);
    const list = Array.isArray(f?.msgs) ? f.msgs : [f];
    const seen = new Set(data.feedback.map(x => x.at));
    for (const m of list.slice(0, 5)) if (m?.text) {
      const e = { date: String(m.date || H).slice(0, 10), text: String(m.text).slice(0, 1500), at: String(m.at || new Date().toISOString()), ...(m.sofort ? { sofort: String(m.sofort).slice(0, 1500) } : {}) };
      if (!seen.has(e.at)) { data.feedback.push(e); seen.add(e.at); }
    }
  } catch (e) { log('Feedback nicht lesbar'); }
}
// alles ohne Antwort aus den letzten 2 Tagen (auch Nachrichten, deren Auswertung beim letzten Mal scheiterte)
fbNews = data.feedback.filter(f => !f.reply && f.date >= addDays(H, -2)).slice(-5);
data.feedback = data.feedback.slice(-40);
if (fbNews.length) log(`Nachrichten: ${fbNews.length}`);
const fbNew = fbNews.at(-1) || null;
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
  const mapped = acts.map(mapActivity).filter(a => a.date && !(a.k === 'other' && !a.km));
  newActs = mapped.filter(a => !known.has(a.id));
  // Bekannte Einheiten mit Profil ergänzen (für die neue, datengestützte Auswertung)
  const enrich = mapped.filter(a => known.has(a.id) && a.profile).map(a => ({ id: a.id, profile: a.profile }));
  if (enrich.length) merge(data, { activities: enrich });
  log(`Garmin: ${delta.days.length} Tage, ${newActs.length} neue Einheiten`);
} catch (e) { errors.push('Garmin: ' + e.message); log('Garmin-Fehler: ' + e.message); }

merge(data, { days: delta.days, activities: newActs });
const today = data.days.find(d => d.date === H);

// Kennzahlen ohne Claude
for (const a of newActs) {
  if (a.k === 'run' && a.hr >= 135 && a.hr <= 152 && a.pace && (a.km || 0) >= 3) { delta.status.z2pace = a.pace; delta.status.z2paceNote = `Letzter lockerer Lauf (${a.date.slice(8, 10)}.${a.date.slice(5, 7)}.): ${a.pace}/km bei Ø-Puls ${a.hr}.`; }
  if (a.k === 'bike' && (a.km || 0) > (data.status.longestRideKm || 0) && !/zwift|virtual|rolle/i.test(a.name)) { delta.status.longestRideKm = a.km; delta.status.longestRideDate = a.date; }
}

// Welcher Tag bekommt eine Tagesbilanz, welche Einheiten werden (neu) ausgewertet?
const sport = a => ['run', 'bike', 'strength'].includes(a.k);
const doneOn = ds => data.activities.filter(a => a.date === ds && sport(a));
let bilanzTag = null;
if (fbNew) bilanzTag = fbNew.date;
else if (doneOn(H).length) bilanzTag = H;
else if (morning && doneOn(addDays(H, -1)).length && !data.days.find(d => d.date === addDays(H, -1))?.done) bilanzTag = addDays(H, -1);
const toAnalyze = new Map(newActs.map(a => [a.id, a]));
if (bilanzTag) for (const a of doneOn(bilanzTag)) if ((fbNew && fbNew.date === bilanzTag) || !a.analysis || !a.analyzedWithProfile) toAnalyze.set(a.id, data.activities.find(x => x.id === a.id) || a);

// Claude-Auswertung
let reco = null, bilanz = null; const extraDays = [];
try {
  const ctx = {
    heute: H, modus: morning ? 'morgens' : 'abends', zielTag: target,
    planZieltag: planned(data, target), planWoche: Array.from({ length: 10 }, (_, i) => addDays(H, i - 3)).map(ds => ({ datum: ds, geplant: (planned(data, ds) || []).map(s => s.t) })),
    regeln: data.plan?.rules?.text || [], zonen: data.plan?.rules?.zones || '', freigabeHarteEinheiten: gate(data) ? 'erreicht am ' + gate(data) : 'noch nicht erreicht',
    ziele: (data.plan?.goals || []).map(g => ({ name: g.name, datum: g.date, ziel: g.target })),
    status: { vdot: data.status.vdot, vdotQuelle: data.status.vdotSource, z2pace: data.status.z2pace, laengsteFahrtKm: data.status.longestRideKm },
    nachtwerte: data.days.filter(d => d.date <= H).slice(-14).map(({ reco: _r, ...d }) => d),
    einheitenZurAuswertung: [...toAnalyze.values()].map(({ analysis: _x, analyzedWithProfile: _y, ...a }) => ({ ...a, geplantAnDemTag: (planned(data, a.date) || []).map(s => s.t) })),
    fruehereEinheiten: data.activities.filter(a => !toAnalyze.has(a.id)).slice(0, 12).map(({ analysis: _x, analyzedWithProfile: _y, ...a }) => a),
    bilanzTag, planBilanzTag: bilanzTag ? (planned(data, bilanzTag) || []).map(s => s.t + (s.min ? ` (${s.min} min)` : '')) : null,
    feedbackNeu: fbNews.map(({ date, text, at, sofort }) => ({ datum: date, zeit: at, text, sofort: sofort || null })),
    feedbackFrueher: data.feedback.filter(f => !fbNews.includes(f)).slice(-8).map(({ date, text, reply }) => ({ datum: date, text, antwort: reply || null })),
    bisherigeEmpfehlungZieltag: (({ reco: r } = data.days.find(d => d.date === target) || {}) => r ? { title: r.title, items: r.items, src: r.src || null, at: r.at } : null)(),
    empfehlungHeute: (({ reco: r, done: dn } = data.days.find(d => d.date === H) || {}) => ({ empfehlung: r ? { title: r.title, src: r.src || null } : null, bilanz: dn || null }))(),
    nachtwerteVonHeuteFehlen: !today || today.rhr == null,
    hinweisMorgen: morning ? null : 'Die Empfehlung ist für morgen. Berücksichtige, was heute tatsächlich trainiert wurde.',
  };
  const res = await askClaude(akey, ctx);
  for (const x of res.analysen || []) { const a = toAnalyze.get(String(x.id)); if (a && x.text) { a.analysis = String(x.text); a.analyzedWithProfile = true; } }
  if (bilanzTag && res.tagesbilanz?.title) bilanz = { status: String(res.tagesbilanz.status || 'anders'), title: String(res.tagesbilanz.title), text: String(res.tagesbilanz.text || ''), at: berlinIso(now) };
  if (res.empfehlung?.items) reco = res.empfehlung;
  for (const x of res.antworten || []) { const f = fbNews[(Number(x?.nr) || 0) - 1]; if (f && x.text) { f.reply = String(x.text).slice(0, 1500); f.replyAt = berlinIso(now); } }
  for (const ch of res.tagesAenderungen || []) {
    const ds = String(ch?.datum || '');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(ds) || ds < H || ds > addDays(H, 7) || ds === target || !ch.empfehlung?.items) continue;
    extraDays.push({ date: ds, reco: { ...ch.empfehlung, at: berlinIso(now), by: 'Claude', src: 'feedback', ...(ds > H ? { preview: true } : {}) } });
  }
  if (res.zusammenfassung) delta.status.summary = String(res.zusammenfassung);
  if (res.vdot?.wert) { delta.status.vdot = Number(res.vdot.wert); delta.status.vdotSource = String(res.vdot.quelle || ''); }
  log(`Claude: ${(res.analysen || []).length} Analysen, Empfehlung ${reco ? 'ja' : 'nein'}, Tagesbilanz ${bilanz ? 'ja' : 'nein'}, Antworten ${(res.antworten || []).length}, Tagesänderungen ${extraDays.length}`);
} catch (e) { errors.push('Claude: ' + e.message); log('Claude-Fehler: ' + e.message); }

if (!reco) reco = ruleReco(data, morning ? today : data.days.find(d => d.date === H), target);
const fromFb = !!reco.nachRueckmeldung; delete reco.nachRueckmeldung;
reco = { ...reco, at: berlinIso(now), by: 'Claude', ...(fromFb ? { src: 'feedback' } : {}) };
if (!morning) { reco.preview = true; reco.reason = (reco.reason || '') + ' Vorschau, wird morgen früh mit den Nachtwerten bestätigt.'; }
const recoDay = { date: target, reco };
const keepToday = !morning && data.days.find(d => d.date === H)?.reco;
const bilanzDays = bilanz ? [{ date: bilanzTag, done: bilanz }] : [];
merge(data, { days: [recoDay, ...bilanzDays], activities: [...newActs, ...[...toAnalyze.values()].filter(a => !newActs.includes(a)).map(a => ({ id: a.id, analysis: a.analysis, analyzedWithProfile: a.analyzedWithProfile }))], status: { ...delta.status, updatedAt: berlinIso(now), lastRun: label, lastError: errors.length ? errors.join(' | ') : null } });
if (keepToday) merge(data, { days: [{ date: H, reco: keepToday }] });
if (extraDays.length) merge(data, { days: extraDays });

writeFileSync(P('data.enc.json'), JSON.stringify(await seal(data)));
writeFileSync(P('updates.ndjson'), '');
log(`Fertig (${label}). Fehler: ${errors.length}`);
if (errors.length && errors.every(e => e.startsWith('Garmin'))) process.exitCode = 0;
