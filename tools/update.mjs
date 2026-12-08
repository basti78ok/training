// Verschlüsselt Trainingsdaten für die Handy-App.
// Die täglichen Updates brauchen KEIN Passwort: Sie verschlüsseln mit dem öffentlichen Schlüssel (pub.json).
// Entschlüsseln kann nur die App mit dem privaten Schlüssel, der seinerseits mit dem App-Passwort verschlüsselt ist (key.enc.json).
//
//   node tools/update.mjs append <delta.json>     Änderung als neue Zeile an updates.ndjson anhängen (tägliche Updates)
//   node tools/update.mjs init <voll.json>        data.enc.json neu schreiben und updates.ndjson leeren
//   TRAINING_KEY='…' node tools/update.mjs show   entschlüsseln und Kurzfassung zeigen (nur mit Passwort)
//   TRAINING_KEY='…' node tools/update.mjs compact   alles zusammenführen, data.enc.json neu, updates.ndjson leeren
//
// Delta-Format: {"days":[{date,...}], "activities":[{id,...}], "status":{...}, "plan":{...}}
//   days und activities werden pro date bzw. id feldweise zusammengeführt, status feldweise (null löscht), plan ersetzt.
import { readFileSync, writeFileSync, existsSync, appendFileSync } from 'node:fs';
import { webcrypto as wc } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const P = n => join(ROOT, n);
const te = new TextEncoder(), td = new TextDecoder();
const b64 = u => Buffer.from(u).toString('base64');
const unb64 = s => new Uint8Array(Buffer.from(s, 'base64'));
const RSA = { name: 'RSA-OAEP', hash: 'SHA-256' };

async function seal(obj) {
  const pub = await wc.subtle.importKey('jwk', JSON.parse(readFileSync(P('pub.json'), 'utf8')), RSA, false, ['encrypt']);
  const raw = wc.getRandomValues(new Uint8Array(32)), iv = wc.getRandomValues(new Uint8Array(12));
  const aes = await wc.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
  const ct = await wc.subtle.encrypt({ name: 'AES-GCM', iv }, aes, te.encode(JSON.stringify(obj)));
  const k = await wc.subtle.encrypt(RSA, pub, raw);
  return { v: 2, k: b64(new Uint8Array(k)), iv: b64(iv), ct: b64(new Uint8Array(ct)), at: new Date().toISOString() };
}
async function privateKey() {
  const pw = process.env.TRAINING_KEY; if (!pw) { console.error('TRAINING_KEY fehlt'); process.exit(2); }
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
export function merge(data, d) {
  data.days ||= []; data.activities ||= []; data.status ||= {};
  for (const x of d.days || []) {
    if (!x || !x.date) continue;
    const i = data.days.findIndex(y => y.date === x.date);
    if (i < 0) data.days.push({ ...x }); else data.days[i] = { ...data.days[i], ...x };
  }
  data.days.sort((a, b) => (a.date < b.date ? -1 : 1));
  for (const x of d.activities || []) {
    if (!x || x.id == null) continue;
    const id = String(x.id), i = data.activities.findIndex(y => String(y.id) === id);
    if (i < 0) data.activities.push({ ...x, id }); else data.activities[i] = { ...data.activities[i], ...x, id };
  }
  data.activities.sort((a, b) => ((a.date + (a.time || '')) < (b.date + (b.time || '')) ? 1 : -1));
  for (const [k, v] of Object.entries(d.status || {})) { if (v === null) delete data.status[k]; else data.status[k] = v; }
  if (d.plan) data.plan = d.plan;
  if (d.config) data.config = { ...(data.config || {}), ...d.config };
  return data;
}
async function current(pk) {
  const data = await open(JSON.parse(readFileSync(P('data.enc.json'), 'utf8')), pk);
  if (existsSync(P('updates.ndjson'))) for (const line of readFileSync(P('updates.ndjson'), 'utf8').split('\n')) if (line.trim()) merge(data, await open(JSON.parse(line), pk));
  return data;
}

const [, , cmd, arg] = process.argv;
if (cmd === 'append') {
  const delta = JSON.parse(readFileSync(arg, 'utf8'));
  appendFileSync(P('updates.ndjson'), JSON.stringify(await seal(delta)) + '\n');
  console.log(`ok: ${(delta.days || []).length} Tage, ${(delta.activities || []).length} Einheiten, status ${delta.status ? 'ja' : 'nein'}`);
} else if (cmd === 'init') {
  writeFileSync(P('data.enc.json'), JSON.stringify(await seal(JSON.parse(readFileSync(arg, 'utf8')))));
  writeFileSync(P('updates.ndjson'), '');
  console.log('data.enc.json neu geschrieben, updates.ndjson geleert');
} else if (cmd === 'show') {
  const d = await current(await privateKey());
  console.log(JSON.stringify({ days: d.days.length, lastDay: d.days.at(-1)?.date, activities: d.activities.length, newest: d.activities[0]?.date, status: d.status?.updatedAt }, null, 1));
} else if (cmd === 'compact') {
  const d = await current(await privateKey());
  writeFileSync(P('data.enc.json'), JSON.stringify(await seal(d)));
  writeFileSync(P('updates.ndjson'), '');
  console.log('zusammengeführt');
} else {
  console.error('Aufruf: node tools/update.mjs append <delta.json> | init <voll.json> | show | compact'); process.exit(2);
}
