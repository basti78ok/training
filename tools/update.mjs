// Verschlüsselt die Trainingsdaten für die Handy-App und führt Änderungen zusammen.
// Aufruf:  TRAINING_KEY='…' node tools/update.mjs <delta.json>        Änderungen einspielen
//          TRAINING_KEY='…' node tools/update.mjs --init <voll.json>  Datei komplett neu schreiben
//          TRAINING_KEY='…' node tools/update.mjs --show               entschlüsselt anzeigen (Kurzfassung)
// Delta-Format: {"days":[{date,...}], "activities":[{id,...}], "status":{...}, "plan":{...}}
//   days: Felder werden pro Datum zusammengeführt (reco wird als Ganzes ersetzt)
//   activities: pro id zusammengeführt
//   status: Felder zusammengeführt, Wert null löscht das Feld
//   plan: ersetzt den ganzen Plan
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { webcrypto as wc } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const KEY = process.env.TRAINING_KEY;
if (!KEY) { console.error('TRAINING_KEY fehlt'); process.exit(2); }
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FILE = join(ROOT, 'data.enc.json');
const ITER = 600000;
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = u => Buffer.from(u).toString('base64');
const unb64 = s => new Uint8Array(Buffer.from(s, 'base64'));

async function key(salt) {
  const base = await wc.subtle.importKey('raw', enc.encode(KEY), 'PBKDF2', false, ['deriveKey']);
  return wc.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function decrypt(box) {
  const k = await key(unb64(box.salt));
  const pt = await wc.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv) }, k, unb64(box.ct));
  return JSON.parse(dec.decode(pt));
}
async function encrypt(obj) {
  const salt = wc.getRandomValues(new Uint8Array(16)), iv = wc.getRandomValues(new Uint8Array(12));
  const k = await key(salt);
  const ct = await wc.subtle.encrypt({ name: 'AES-GCM', iv }, k, enc.encode(JSON.stringify(obj)));
  return { v: 1, kdf: 'PBKDF2-SHA256', iter: ITER, salt: b64(salt), iv: b64(iv), ct: b64(new Uint8Array(ct)), updated: new Date().toISOString() };
}
function merge(data, d) {
  data.days ||= []; data.activities ||= []; data.status ||= {};
  for (const x of d.days || []) {
    if (!x || !x.date) continue;
    const i = data.days.findIndex(y => y.date === x.date);
    if (i < 0) data.days.push({ ...x }); else data.days[i] = { ...data.days[i], ...x };
  }
  data.days.sort((a, b) => (a.date < b.date ? -1 : 1));
  if (data.days.length > 400) data.days = data.days.slice(-400);
  for (const x of d.activities || []) {
    if (!x || x.id == null) continue;
    x.id = String(x.id);
    const i = data.activities.findIndex(y => String(y.id) === x.id);
    if (i < 0) data.activities.push({ ...x }); else data.activities[i] = { ...data.activities[i], ...x };
  }
  data.activities.sort((a, b) => ((a.date + (a.time || '')) < (b.date + (b.time || '')) ? 1 : -1));
  if (data.activities.length > 400) data.activities = data.activities.slice(0, 400);
  for (const [k, v] of Object.entries(d.status || {})) { if (v === null) delete data.status[k]; else data.status[k] = v; }
  if (d.plan) data.plan = d.plan;
  if (d.config) data.config = { ...(data.config || {}), ...d.config };
  return data;
}

const [, , a1, a2] = process.argv;
if (a1 === '--show') {
  const data = await decrypt(JSON.parse(readFileSync(FILE, 'utf8')));
  const days = data.days || [];
  console.log(JSON.stringify({ days: days.length, lastDay: days.at(-1)?.date, activities: (data.activities || []).length, newestActivity: data.activities?.[0]?.date, status: data.status?.updatedAt }, null, 1));
} else if (a1 === '--init') {
  const full = JSON.parse(readFileSync(a2, 'utf8'));
  writeFileSync(FILE, JSON.stringify(await encrypt(full)));
  console.log('neu geschrieben:', FILE);
} else if (a1) {
  const delta = JSON.parse(readFileSync(a1, 'utf8'));
  const data = existsSync(FILE) ? await decrypt(JSON.parse(readFileSync(FILE, 'utf8'))) : {};
  merge(data, delta);
  writeFileSync(FILE, JSON.stringify(await encrypt(data)));
  console.log(`ok: ${(delta.days || []).length} Tage, ${(delta.activities || []).length} Einheiten, status ${delta.status ? 'ja' : 'nein'}`);
} else {
  console.error('Aufruf: node tools/update.mjs <delta.json> | --init <voll.json> | --show'); process.exit(2);
}
