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
  if (d.nutriProfile) data.nutriProfile = { ...(data.nutriProfile || {}), ...d.nutriProfile };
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

/* ---------- Nacht-Check ---------- */
// "Im Keller" wird an deiner eigenen Basis gemessen (Median der letzten 28 Tage), nicht am Garmin-Status.
const median = a => { const v = a.filter(x => x != null).sort((x, y) => x - y), n = v.length; return n ? (n % 2 ? v[(n - 1) / 2] : (v[n / 2 - 1] + v[n / 2]) / 2) : null; };
function nightScore(data, ds) {
  const d = (data.days || []).find(x => x.date === ds);
  if (!d || d.hrv == null || d.rhr == null) return null;
  const prev = data.days.filter(x => x.date < ds && x.date >= addDays(ds, -28));
  const bh = median(prev.map(x => x.hrv)), br = median(prev.map(x => x.rhr));
  const base = { date: ds, hrv: d.hrv, rhr: d.rhr, sleep: d.sleepScore ?? null, bb: d.bbMax ?? null };
  if (bh == null || br == null || prev.filter(x => x.hrv != null).length < 7) return { ...base, level: 'unbekannt', pts: 0 };
  const dr = d.rhr - br, q = d.hrv / bh;
  const pR = dr >= 7 ? 3 : dr >= 5 ? 2 : dr >= 3 ? 1 : 0;
  const pH = q <= 0.72 ? 3 : q <= 0.82 ? 2 : q <= 0.9 ? 1 : 0;
  const pS = base.sleep == null ? 0 : base.sleep < 45 ? 2 : base.sleep < 60 ? 1 : 0;
  const pB = base.bb == null ? 0 : base.bb < 25 ? 2 : base.bb < 35 ? 1 : 0;
  return { ...base, pts: pR + pH + pS + pB, baseHrv: Math.round(bh), baseRhr: Math.round(br), hard: dr >= 8 || q <= 0.7 };
}
function nightCheck(data, ds) {
  const s = nightScore(data, ds); if (!s) return null;
  const detail = [`HRV ${s.hrv}${s.baseHrv ? ` (Ø ${s.baseHrv})` : ''}`, `Ruhepuls ${s.rhr}${s.baseRhr ? ` (Ø ${s.baseRhr})` : ''}`, s.sleep != null ? `Schlaf ${s.sleep}` : '', s.bb != null ? `Body Battery ${s.bb}` : ''].filter(Boolean).join(' · ');
  if (s.level === 'unbekannt') return { ...s, verdict: s.rhr >= 65 ? 'pause' : s.rhr >= 63 ? 'locker' : 'machbar', text: 'Noch zu wenige Nächte für deinen persönlichen Schnitt, es gilt nur die Ruhepuls-Regel.', detail };
  const p = nightScore(data, addDays(ds, -1));
  const keller = s.hard || s.pts >= 5 || (s.pts >= 4 && (p?.pts ?? 0) >= 3);
  s.level = keller ? 'keller' : s.pts >= 3 ? 'schlecht' : s.pts >= 2 ? 'angespannt' : 'ok';
  const rule = s.rhr >= 65 ? 'pause' : s.rhr >= 63 ? 'locker' : null;
  s.verdict = keller ? 'erholung' : (s.level === 'schlecht' || rule === 'pause') ? 'pause' : (s.level === 'angespannt' || rule === 'locker') ? 'locker' : 'machbar';
  s.text = keller ? 'Deine Werte sind im Keller. Zwei Ruhetage sind eingetragen, danach prüft die App jeden Morgen, ob sie wieder stabil sind.'
    : s.verdict === 'pause' ? (s.level === 'schlecht' ? 'Deine Werte liegen klar unter deinem Schnitt. Heute ist Pause sinnvoller als Training.' : `Ruhepuls ${s.rhr}: nach deiner Regel ab 65 heute Ruhetag.`)
    : s.verdict === 'locker' ? (s.level === 'angespannt' ? 'Deine Werte liegen etwas unter deinem Schnitt. Training geht, aber nur locker.' : `Ruhepuls ${s.rhr}: nach deiner Regel heute nur locker.`)
    : 'Deine Werte liegen im normalen Bereich. Das Training ist so machbar.';
  s.detail = detail;
  return s;
}
const restItem = { k: 'rest', min: 0, t: 'Ruhetag', d: 'Kein Training. Spazieren ist okay. Viel schlafen, normal essen und genug trinken.' };
const blockOn = (data, ds) => (data.recovery || []).find(b => b.start <= ds && ds <= b.end);
function blockReco(b, ds) {
  const n = Math.round((Date.parse(ds) - Date.parse(b.start)) / 864e5) + 1, tot = Math.round((Date.parse(b.end) - Date.parse(b.start)) / 864e5) + 1;
  return { level: 'rot', label: 'Erholung', title: `Ruhetag (Erholung, Tag ${n} von ${tot})`, items: [restItem], src: 'erholung',
    reason: `Ab dem ${Number(addDays(b.end, 1).slice(8, 10))}.${Number(addDays(b.end, 1).slice(5, 7))}. prüft die App jeden Morgen, ob deine Werte wieder stabil sind. Bis dahin: früh schlafen, normal essen, genug trinken.${n >= 4 ? ' Hält das an oder fühlst du dich krank, lass dich hausärztlich durchchecken.' : ''}` };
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
Regeln: Grundlage ist der Plan des Zieltags. Danach gelten die Regeln im Kontext (Freigabe harter Einheiten, Ruhepuls-Regel). Zusätzlich vorsichtig, wenn die Nacht klar schlecht war (Schlafscore < 60, HRV deutlich unter hrvLow, Body-Battery-Höchstwert < 35). Höchstens eine harte Einheit pro Woche. Ausgefallene Einheiten werden nicht nachgeholt.
"nachtCheckHeute" ist verbindlich für heute: "erholung" oder "pause" heißt Ruhetag, "locker" heißt keine harte Einheit. Liegt der Zieltag in "erholungsblock", ist er ein Ruhetag. Ist der Block heute beendet ("beendet" = heute), ist der erste Tag danach nur locker und höchstens 45 Minuten. "essen" ist, was er erzählt hat; erwähne es nur, wenn es eine Leistung oder die Erholung plausibel erklärt. Keine Diagnosen; bei Krankheitszeichen Pause.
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
let fbNews = [], wantWeek = false;
const fbRaw = (process.env.FEEDBACK || '').trim();
data.feedback ||= [];
if (fbRaw) {
  try {
    const box = JSON.parse(fbRaw.startsWith('{') ? fbRaw : Buffer.from(fbRaw, 'base64').toString('utf8')); const f = await open(box, pk);
    const list = Array.isArray(f?.msgs) ? f.msgs : (f?.text ? [f] : []);
    data.food ||= [];
    const seenF = new Set(data.food.map(x => x.at));
    for (const m of (Array.isArray(f?.food) ? f.food : []).slice(0, 10)) if (m?.text && !seenF.has(String(m.at))) {
      data.food.push({ date: String(m.date || H).slice(0, 10), text: String(m.text).slice(0, 2000), at: String(m.at || new Date().toISOString()) }); seenF.add(String(m.at));
    }
    if (f?.profile && typeof f.profile === 'object') { const pr = f.profile; data.nutriProfile = { ...(data.nutriProfile || {}), weight: pr.weight ? Number(pr.weight) || null : null, supplements: String(pr.supplements || '').slice(0, 500), diet: String(pr.diet || '').slice(0, 500), at: berlinIso(new Date()) }; }
    if (f?.weekReport) wantWeek = true;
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

// Nacht-Check für heute und Erholungsblock (2 Ruhetage, verlängert, bis die Werte stabil sind)
data.recovery ||= [];
let check = null, blockNews = null;
const sportToday = data.activities.some(a => a.date === H && ['run', 'bike', 'strength'].includes(a.k));
if (today && today.hrv != null && today.rhr != null) {
  check = nightCheck(data, H);
  const open = data.recovery.find(b => !b.closed);
  if (open && H > open.end) {
    const days = Math.round((Date.parse(H) - Date.parse(open.start)) / 864e5);
    if (check.level === 'ok' || check.level === 'unbekannt') { open.closed = H; open.result = 'stabil'; blockNews = 'beendet'; }
    else if (days < 5) { open.end = H; open.extended = (open.extended || 0) + 1; open.reason = `Deine Werte sind noch nicht stabil (${check.detail}). Der Erholungsblock geht einen Tag weiter.`; blockNews = 'verlängert'; }
    else { open.closed = H; open.result = 'max'; blockNews = 'maximal'; }
  } else if (!open && check.level === 'keller') {
    const start = (morning || !sportToday) ? H : addDays(H, 1);
    data.recovery.push({ start, end: addDays(start, 1), reason: `Deine Werte sind im Keller (${check.detail}). Zwei Ruhetage sind eingetragen.`, at: berlinIso(now) });
    blockNews = 'neu';
  }
  data.recovery = data.recovery.slice(-12);
  const blk = blockOn(data, H);
  const endTxt = blk ? `${Number(blk.end.slice(8, 10))}.${Number(blk.end.slice(5, 7))}.` : '';
  const ckText = !blk ? check.text : blockNews === 'neu' ? 'Deine Werte sind im Keller. Zwei Ruhetage sind eingetragen, danach prüft die App jeden Morgen, ob sie wieder stabil sind.'
    : blockNews === 'verlängert' ? `Deine Werte sind noch nicht stabil. Der Erholungsblock geht bis ${endTxt} weiter.` : `Du bist im Erholungsblock bis ${endTxt}.`;
  merge(data, { days: [{ date: H, check: { verdict: blk ? 'erholung' : check.verdict, level: check.level, text: ckText, detail: check.detail, pts: check.pts ?? null } }] });
  log('Nacht-Check erledigt'); // keine Werte oder Stufen ins öffentliche Protokoll
}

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
    nachtCheckHeute: check ? { urteil: check.verdict, stufe: check.level, text: check.text, werte: check.detail } : null,
    erholungsblock: (b => b ? { von: b.start, bis: b.end, grund: b.reason, beendet: b.closed || null } : null)(data.recovery.find(b => !b.closed) || data.recovery.find(b => b.closed === H)),
    essen: (data.food || []).filter(f => f.date >= addDays(H, -1)).map(f => ({ datum: f.date, text: f.text })),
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
// Nacht-Check und Erholungsblock haben Vorrang vor der Empfehlung
const easy = s => s.hard ? { k: 'run', min: 30, t: 'Lauf locker 30 min', d: `Statt ${s.t}. Puls 135 bis 150.` } : s;
const blkT = blockOn(data, target);
if (blkT) reco = { ...blockReco(blkT, target), at: reco.at, by: 'App', ...(reco.preview ? { preview: true } : {}) };
else if (target === H && check) {
  if (check.verdict === 'pause' && (reco.items || []).some(x => x.k !== 'rest')) reco = { ...reco, level: 'rot', label: 'Ruhetag', title: 'Ruhetag', items: [restItem], reason: `${check.text} ${check.detail}.` };
  else if (check.verdict === 'locker' && (reco.items || []).some(x => x.hard)) { const it = reco.items.map(easy); reco = { ...reco, level: 'gelb', label: 'Nur locker', items: it, title: it.map(x => x.t).join(' + ') }; }
}
if (blockNews === 'beendet' && target === H) { const it = (reco.items || []).map(x => x.hard ? easy(x) : (x.min > 45 ? { ...x, min: 45 } : x)); reco = { ...reco, items: it, reason: `Erholungsblock beendet, deine Werte sind wieder stabil (${check.detail}). Heute nur locker und höchstens 45 Minuten. ` + (reco.reason || '') }; }
// weitere Tage des Erholungsblocks als Ruhetage eintragen
for (const b of data.recovery.filter(x => !x.closed || x.closed === H)) for (let ds = b.start; ds <= b.end; ds = addDays(ds, 1)) if (ds >= H && ds !== target) extraDays.push({ date: ds, reco: { ...blockReco(b, ds), at: berlinIso(now), by: 'App', ...(ds > H ? { preview: true } : {}) } });
const recoDay = { date: target, reco };
const keepToday = !morning && data.days.find(d => d.date === H)?.reco;
const bilanzDays = bilanz ? [{ date: bilanzTag, done: bilanz }] : [];
merge(data, { days: [recoDay, ...bilanzDays], activities: [...newActs, ...[...toAnalyze.values()].filter(a => !newActs.includes(a)).map(a => ({ id: a.id, analysis: a.analysis, analyzedWithProfile: a.analyzedWithProfile }))], status: { ...delta.status, updatedAt: berlinIso(now), lastRun: label, lastError: errors.length ? errors.join(' | ') : null } });
if (keepToday) merge(data, { days: [{ date: H, reco: keepToday }] });
if (extraDays.length) merge(data, { days: extraDays });

/* ---------- Gesundheit & Essen ---------- */
data.food = (data.food || []).filter(f => f.date >= addDays(H, -60)).sort((a, b) => (a.at < b.at ? -1 : 1));
data.foodReports ||= {};
const NUTRI_SOURCES = {
  'ACSM 2016': 'Thomas, Erdman, Burke: Nutrition and Athletic Performance (ACSM, Academy of Nutrition and Dietetics, Dietitians of Canada). Med Sci Sports Exerc 2016',
  'ISSN Timing 2017': 'Kerksick et al.: ISSN Position Stand Nutrient Timing. J Int Soc Sports Nutr 2017',
  'ISSN Protein 2017': 'Jäger et al.: ISSN Position Stand Protein and Exercise. J Int Soc Sports Nutr 2017',
  'ISSN Probiotika 2019': 'Jäger et al.: ISSN Position Stand Probiotics. J Int Soc Sports Nutr 2019',
  'IOC Supplemente 2018': 'Maughan et al.: IOC Consensus Statement Dietary Supplements and the High-Performance Athlete. Br J Sports Med 2018',
  'IOC REDs 2023': 'Mountjoy et al.: IOC Consensus Statement on Relative Energy Deficiency in Sport. Br J Sports Med 2023',
  'Walsh 2018': 'Walsh: Recommendations to maintain immune health in athletes. Eur J Sport Sci 2018',
  'Cochrane Vitamin C 2013': 'Hemilä, Chalker: Vitamin C for preventing and treating the common cold. Cochrane Review 2013',
  'Hemilä Zink 2017': 'Hemilä: Zinc lozenges and the common cold. JRSM Open 2017',
  'Martineau 2017': 'Martineau et al.: Vitamin D supplementation to prevent acute respiratory tract infections. BMJ 2017',
  'Prather 2015': 'Prather et al.: Behaviorally assessed sleep and susceptibility to the common cold. Sleep 2015',
  'DGE': 'Referenzwerte der Deutschen Gesellschaft für Ernährung',
};
async function askNutrition(key, ctx, kind) {
  const day = kind === 'tag';
  const prompt = `Du bist evidenzbasierter Sporternährungsberater für einen 22-jährigen Hobby-Ausdauersportler (Laufen, Rad, etwas Kraft), 1,84 m groß. Er zählt keine Kalorien und will das auch nicht. Er erzählt frei, was er gegessen hat. Du verbindest Essen, Training und Nachtwerte von Garmin zu einem ehrlichen, wissenschaftlich fundierten Bild${day ? ' für einen Tag' : ' für die letzten 7 Tage'}.
Regeln:
- Mengen schätzt du nur grob aus seiner Beschreibung und sagst, dass es Schätzungen sind. Keine Kalorienzahlen, keine Kalorienziele, kein Thema Abnehmen, außer er fragt ausdrücklich danach.
- Kohlenhydrate und Eiweiß darfst du grob in Gramm einordnen und, wenn "angaben.weight" bekannt ist, in g pro kg. Vergleichsmaßstab (ACSM 2016): Kohlenhydrate 3–5 g/kg an leichten Tagen, 5–7 g/kg bei etwa 1 Stunde moderatem Training, 6–10 g/kg bei 1–3 Stunden; Eiweiß 1,2–2,0 g/kg, auf mehrere Mahlzeiten verteilt (ISSN Protein 2017). Bei Einheiten über 60 Minuten mit höherer Intensität 30–60 g Kohlenhydrate pro Stunde (ISSN Timing 2017).
- Bezieh das Training ein (Dauer, Intensität laut "profile", Belastung), die Nachtwerte (HRV, Ruhepuls, Schlaf, Body Battery, mit seinem Schnitt) und den Plan für morgen. Sag nur dann, dass das Essen einen Wert erklären könnte, wenn das plausibel ist, und formuliere es als Möglichkeit.
${day ? '- Läuft der Tag noch ("tagVorbei": false), bewerte das bisher Gegessene im Verhältnis zur Uhrzeit und sag in "heuteNoch", was im Rest des Tages noch sinnvoll ist, vor allem vor und nach dem Training.\n' : ''}- Vitamine, Mineralstoffe und Ballaststoffe: Nenne nur, was nach seiner Beschreibung wahrscheinlich knapp war (zum Beispiel Vitamin C, Folat, Kalzium, Eisen, Jod, Omega-3, Ballaststoffe), und gib konkrete, alltagstaugliche Lebensmittel als Ausgleich.
- Nahrungsergänzung: "angaben.supplements" nimmt er schon. Empfiehl davon nichts doppelt. Zink-Lutschtabletten nur kurzzeitig bei den ersten Erkältungszeichen, keine dauerhaft hohe Zinkmenge empfehlen (EFSA-Obergrenze 25 mg pro Tag aus Ergänzungsmitteln und Essen beachten).
- Jede Empfehlung bekommt "evidenz": "stark" (Metaanalysen oder Konsens), "mittel" (mehrere Studien, nicht ganz einheitlich) oder "schwach" (wenige Studien oder nur Mechanismus). Als "quelle" nur einer dieser Kurznamen, sonst null: ${Object.keys(NUTRI_SOURCES).join(', ')}. Erfinde keine Quellen, Studien oder Zahlen.
- Belegte Punkte zum Infektschutz: genug Energie und Kohlenhydrate rund um harte und lange Einheiten (Walsh 2018, IOC REDs 2023), mindestens 7 Stunden Schlaf (Prather 2015, Walsh 2018), Vitamin C halbierte in Studien mit Marathonläufern und anderen stark körperlich Belasteten das Erkältungsrisiko (Cochrane Vitamin C 2013), Vitamin D schützt vor allem bei niedrigem Spiegel und täglicher oder wöchentlicher Einnahme (Martineau 2017), Probiotika mit bestimmten Stämmen können Atemwegsinfekte etwas verringern (ISSN Probiotika 2019, eher mittel).
- Keine Diagnosen. Gibt es Hinweise auf Krankheit, starke Müdigkeit über Tage, sehr wenig Essen über mehrere Tage oder auf eine Essstörung, dann keine Zahlen: sprich es ruhig in "hinweis" an und nenne Hausarzt oder Ernährungsfachkraft.
- Deutsch, per du, direkt, konkret, ohne Floskeln und ohne Werbeton.
Antworte NUR mit JSON:
${day
    ? '{"kurz":"2–3 Sätze Gesamtbild des Tages","training":"2–4 Sätze: Essen gegenüber Training und Erholung, mit groben Schätzungen und dem passenden Leitlinienbereich","gut":["..."],"luecken":[{"was":"Nährstoff","warum":"1 Satz","lebensmittel":["...","..."]}],"tipps":[{"text":"...","evidenz":"stark|mittel|schwach","quelle":"Kurzname oder null"}],"infekt":[{"text":"...","evidenz":"...","quelle":"..."}],"heuteNoch":null,"morgen":"1–2 Sätze passend zum Plan für morgen","hinweis":null}'
    : '{"kurz":"2–3 Sätze","muster":["wiederkehrende Muster zwischen Essen, Training und Nachtwerten"],"staerken":["..."],"luecken":[{"was":"...","warum":"...","lebensmittel":["..."]}],"lebensmittel":[{"was":"Lebensmittel","warum":"wofür, 1 Satz","evidenz":"stark|mittel|schwach","quelle":"Kurzname oder null"}],"infekt":[{"text":"...","evidenz":"...","quelle":"..."}],"fokus":"ein Schwerpunkt für die nächste Woche","hinweis":null}'}

KONTEXT:
${JSON.stringify(ctx)}`;
  const r = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': key, 'anthropic-version': '2023-06-01' }, body: JSON.stringify({ model: MODEL, max_tokens: 3500, messages: [{ role: 'user', content: prompt }] }) });
  if (!r.ok) throw new Error(`Claude API HTTP ${r.status}`);
  const j = await r.json(); const txt = (j.content || []).filter(c => c.type === 'text').map(c => c.text).join('');
  const out = JSON.parse(txt.slice(txt.indexOf('{'), txt.lastIndexOf('}') + 1));
  const ok = x => (x && NUTRI_SOURCES[x]) ? x : null;
  for (const k of ['tipps', 'infekt', 'lebensmittel']) if (Array.isArray(out[k])) out[k] = out[k].map(t => ({ ...t, quelle: ok(t.quelle) }));
  return out;
}
const dayCtx = ds => {
  const d = data.days.find(x => x.date === ds) || {}, sc = nightScore(data, ds);
  return { datum: ds, essen: data.food.filter(f => f.date === ds).map(f => ({ zeit: f.at, text: f.text })),
    training: data.activities.filter(a => a.date === ds).map(({ analysis, analyzedWithProfile: _y, short: _s, ...a }) => ({ ...a, auswertung: analysis || null })),
    geplant: (planned(data, ds) || []).map(s => s.t), nacht: sc ? { hrv: sc.hrv, rhr: sc.rhr, schlaf: sc.sleep, bodyBattery: sc.bb, schnittHrv: sc.baseHrv ?? null, schnittRuhepuls: sc.baseRhr ?? null } : null,
    nachtCheck: d.check || null, empfehlung: d.reco ? d.reco.title : null };
};
const reportsDone = [];
for (const ds of [addDays(H, -1), H]) {
  const entries = data.food.filter(f => f.date === ds); if (!entries.length) continue;
  const old = data.foodReports[ds], lastAt = entries.at(-1).at, nActs = data.activities.filter(a => a.date === ds).length;
  const final = ds < H;
  if (old && old.basis?.lastAt === lastAt && old.basis?.acts === nActs && (old.basis?.final || !final)) continue;
  try {
    const ctx = { ...dayCtx(ds), tagVorbei: final || hour >= 22, uhrzeit: berlinIso(now).slice(11, 16), angaben: data.nutriProfile || null,
      vortag: dayCtx(addDays(ds, -1)), morgen: { datum: addDays(ds, 1), geplant: (planned(data, addDays(ds, 1)) || []).map(s => s.t), empfehlung: data.days.find(x => x.date === addDays(ds, 1))?.reco?.title || null } };
    const rep = await askNutrition(akey, ctx, 'tag');
    data.foodReports[ds] = { ...rep, at: berlinIso(now), basis: { lastAt, acts: nActs, final, entries: entries.length } };
    reportsDone.push(ds);
  } catch (e) { errors.push('Ernährung: ' + e.message); log('Ernährungs-Fehler: ' + e.message); }
}
for (const k of Object.keys(data.foodReports)) if (k < addDays(H, -45)) delete data.foodReports[k];
const foodDays7 = new Set(data.food.filter(f => f.date > addDays(H, -7)).map(f => f.date)).size;
const weekDue = wantWeek || (process.env.RUN_EVENT === 'schedule' && !morning && wdi(H) === 6 && foodDays7 >= 3 && (!data.foodWeek || data.foodWeek.to !== H));
if (weekDue && foodDays7 >= 1) {
  try {
    const ctx = { zeitraum: { von: addDays(H, -6), bis: H }, angaben: data.nutriProfile || null, tage: Array.from({ length: 7 }, (_, i) => dayCtx(addDays(H, i - 6))), naechsteWoche: Array.from({ length: 7 }, (_, i) => ({ datum: addDays(H, i + 1), geplant: (planned(data, addDays(H, i + 1)) || []).map(s => s.t) })) };
    data.foodWeek = { ...(await askNutrition(akey, ctx, 'woche')), at: berlinIso(now), from: addDays(H, -6), to: H, days: foodDays7 };
    reportsDone.push('Woche');
  } catch (e) { errors.push('Ernährung Woche: ' + e.message); log('Ernährungs-Fehler Woche: ' + e.message); }
}
if (reportsDone.length) log(`Ernährungsberichte: ${reportsDone.length}`);
data.status.lastError = errors.length ? errors.join(' | ') : null;

writeFileSync(P('data.enc.json'), JSON.stringify(await seal(data)));
writeFileSync(P('updates.ndjson'), '');
log(`Fertig (${label}). Fehler: ${errors.length}`);
if (errors.length && errors.every(e => e.startsWith('Garmin'))) process.exitCode = 0;
