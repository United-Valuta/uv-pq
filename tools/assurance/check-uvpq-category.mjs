#!/usr/bin/env node
// United Valuta Cryptography Assurance Lab: category gate for UV-PQ.
//
// Reads UV-PQ's own suite and policy definitions (TypeScript reference + Rust core) as TEXT,
// maps every suite id to its components via data/register.json, and fails when a policy or
// profile that must be NIST category 5 admits anything weaker. It also fails when UV-PQ defines
// a suite id the register has not assessed, or when a required policy cannot be found
// (fail closed: "not found" is never "pass").
//
// It runs no UV-PQ code, needs no network and no dependencies (Node >= 20).
//
// Usage:
//   node tools/check-uvpq-category.mjs --uvpq <path to uv-pq repo root> [--register <register.json>] [--json]
// Exit: 0 = pass, 1 = a requirement is violated, 2 = configuration error (file or policy not found).

import { readFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));

export function parseArgs(argv) {
  const out = { uvpq: null, register: join(here, '..', 'data', 'register.json'), json: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--uvpq') out.uvpq = argv[++i];
    else if (a === '--register') out.register = argv[++i];
    else if (a === '--json') out.json = true;
    else throw new ConfigError(`unknown argument ${a}`);
  }
  if (!out.uvpq) throw new ConfigError('--uvpq <path> is required');
  return out;
}

export class ConfigError extends Error {}

const hex = (n) => '0x' + n.toString(16).padStart(4, '0');

/** Text from the first '{' at or after `from` up to its matching '}' (comments are not special-cased; UV-PQ bodies have no braces in comments). */
export function braceBody(text, from) {
  const open = text.indexOf('{', from);
  if (open < 0) return null;
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === '{') depth++;
    else if (text[i] === '}') { depth--; if (depth === 0) return text.slice(open + 1, i); }
  }
  return null;
}

const stripLineComments = (s) => s.replace(/\/\/[^\n]*/g, '');

// ---------------------------------------------------------------- Rust
export function parseRust(suitesRs, releaseRs = '') {
  const consts = new Map();
  for (const m of suitesRs.matchAll(/pub const (\w+): u16 = (0x[0-9A-Fa-f]+);/g)) consts.set(m[1], parseInt(m[2], 16));
  const all = stripLineComments(suitesRs + '\n' + releaseRs);
  const resolve = (body) => {
    const ids = [];
    for (const m of body.matchAll(/\b(KEM_\w+|SIG_\w+|AEAD_\w+)\b/g)) {
      if (!consts.has(m[1])) throw new ConfigError(`Rust: unresolved suite constant ${m[1]}`);
      ids.push(consts.get(m[1]));
    }
    return [...new Set(ids)];
  };
  const policies = new Map();
  for (const m of all.matchAll(/fn (\w+)\(\) -> (?:Self|Policy) \{/g)) {
    const body = braceBody(all, m.index + m[0].length - 1);
    if (body && /\bkem\s*:/.test(body)) policies.set(m[1], resolve(body));
  }
  const profiles = new Map();
  for (const fnName of ['kem_suite', 'sig_suite', 'root_sig_suite']) {
    const at = all.indexOf(`fn ${fnName}(self)`);
    if (at < 0) continue;
    const body = braceBody(all, at);
    for (const m of body.matchAll(/Profile::(\w+)\s*=>\s*(\w+)/g)) {
      if (!consts.has(m[2])) throw new ConfigError(`Rust: unresolved suite constant ${m[2]} in ${fnName}`);
      const list = profiles.get(m[1]) ?? [];
      list.push(consts.get(m[2]));
      profiles.set(m[1], [...new Set(list)]);
    }
  }
  return { defined: [...new Set(consts.values())], policies, profiles };
}

// ---------------------------------------------------------- TypeScript
export function parseTs(suitesTs) {
  const src = stripLineComments(suitesTs.replace(/\/\*[\s\S]*?\*\//g, ''));
  const consts = new Map();
  for (const group of ['KemSuite', 'SigSuite', 'AeadSuite']) {
    const at = src.search(new RegExp(`export const ${group} = \\{`));
    if (at < 0) throw new ConfigError(`TS: ${group} not found`);
    const body = braceBody(src, at);
    for (const m of body.matchAll(/(\w+):\s*(0x[0-9A-Fa-f]+)/g)) {
      if (/RESERVED/.test(m[1])) continue; // reserved ids are refused by the library itself
      consts.set(`${group}.${m[1]}`, parseInt(m[2], 16));
    }
  }
  const resolve = (body) => {
    const ids = [];
    for (const m of body.matchAll(/\b((?:KemSuite|SigSuite|AeadSuite)\.\w+)\b/g)) {
      if (!consts.has(m[1])) throw new ConfigError(`TS: unresolved suite constant ${m[1]}`);
      ids.push(consts.get(m[1]));
    }
    return [...new Set(ids)];
  };
  const policies = new Map();
  for (const m of src.matchAll(/export const (\w+): Policy = /g)) {
    const body = braceBody(src, m.index);
    if (body) policies.set(m[1], resolve(body));
  }
  const profiles = new Map();
  const ps = src.search(/export const PROFILE_SUITES/);
  if (ps >= 0) {
    // The type annotation contains braces-free generics; the object literal is the first '{' after '= Object.freeze('.
    const eq = src.indexOf('Object.freeze(', ps);
    const body = braceBody(src, eq);
    for (const m of body.matchAll(/\[Profile\.(\w+)\]:\s*Object\.freeze\(/g)) {
      profiles.set(m[1], resolve(braceBody(body, m.index)));
    }
  }
  return { defined: [...new Set(consts.values())], policies, profiles };
}

// ------------------------------------------------------------ evaluate
export function suiteCategory(register, id) {
  const s = register.uvpqSuites[hex(id)];
  if (!s) return { known: false, category: null, components: [] };
  const pq = s.components.map((c) => {
    const comp = register.components[c];
    if (!comp) throw new ConfigError(`register: component ${c} of suite ${hex(id)} is not defined`);
    return comp;
  }).filter((c) => c.pq);
  const category = pq.length ? Math.min(...pq.map((c) => c.category)) : 0;
  return { known: true, category, components: s.components, name: s.name };
}

export function evaluate(register, parsed) {
  const req = register.policyRequirements;
  const min = req.minCategory;
  const findings = [];
  const rows = [];
  for (const lang of ['ts', 'rust']) {
    const p = parsed[lang];
    if (!p) continue;
    for (const id of p.defined) {
      if (!register.uvpqSuites[hex(id)]) findings.push({ lang, level: 'FAIL', what: `suite ${hex(id)}`, why: 'defined in UV-PQ but not assessed in the register (add it to data/register.json with sourced categories)' });
    }
    const lookup = (name) => name.startsWith('PROFILE:') ? p.profiles.get(name.slice(8)) : p.policies.get(name);
    const check = (name, required) => {
      const ids = lookup(name);
      if (!ids) {
        if (required) findings.push({ lang, level: 'CONFIG', what: name, why: 'required policy/profile not found in UV-PQ source (fail closed)' });
        return;
      }
      const suites = ids.map((id) => ({ id: hex(id), ...suiteCategory(register, id) }));
      const weakest = suites.length ? Math.min(...suites.map((s) => (s.known ? s.category : -1))) : null;
      const ok = !required || (suites.length > 0 && suites.every((s) => s.known && s.category >= min));
      rows.push({ lang, name, required, suites: suites.map((s) => `${s.id}(cat ${s.known ? s.category : '?'})`), weakest, result: required ? (ok ? 'PASS' : 'FAIL') : 'INFO' });
      if (!ok) {
        const bad = suites.filter((s) => !s.known || s.category < min).map((s) => `${s.id} cat ${s.known ? s.category : 'unassessed'}`);
        findings.push({ lang, level: 'FAIL', what: name, why: suites.length ? `admits below category ${min}: ${bad.join(', ')}` : 'empty policy' });
      }
    };
    for (const entry of req[lang]) {
      // An entry is a name, or { name, ifDefined: "0x...." }: required only once UV-PQ defines that suite.
      const e = typeof entry === 'string' ? { name: entry } : entry;
      if (e.ifDefined && !p.defined.includes(parseInt(e.ifDefined, 16))) {
        rows.push({ lang, name: e.name, required: false, suites: [], weakest: null, result: `SKIP (suite ${e.ifDefined} not defined in this UV-PQ revision)` });
        continue;
      }
      check(e.name, true);
    }
    for (const name of req.informational?.[lang] ?? []) check(name, false);
  }
  const status = findings.some((f) => f.level === 'CONFIG') ? 'CONFIG_ERROR' : findings.length ? 'FAIL' : 'PASS';
  return { status, minCategory: min, rows, findings };
}

export function loadUvpq(root) {
  const files = {
    ts: join(root, 'ts', 'src', 'suites.ts'),
    rust: join(root, 'rust', 'uvpq', 'src', 'suites.rs'),
    release: join(root, 'rust', 'uvpq', 'src', 'release.rs'),
  };
  for (const k of ['ts', 'rust']) if (!existsSync(files[k])) throw new ConfigError(`not found: ${files[k]}`);
  return {
    ts: parseTs(readFileSync(files.ts, 'utf8')),
    rust: parseRust(readFileSync(files.rust, 'utf8'), existsSync(files.release) ? readFileSync(files.release, 'utf8') : ''),
  };
}

function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
    const register = JSON.parse(readFileSync(args.register, 'utf8'));
    const result = evaluate(register, loadUvpq(args.uvpq));
    result.registerVersion = register.version;
    if (args.json) {
      process.stdout.write(JSON.stringify(result, null, 2) + '\n');
    } else {
      console.log(`UV-PQ category gate (register ${register.version}, minimum category ${result.minCategory})`);
      for (const r of result.rows) console.log(`  ${r.result.padEnd(4)} ${r.lang.padEnd(4)} ${r.name.padEnd(22)} ${r.suites.join(' ')}`);
      for (const f of result.findings) console.log(`  ${f.level}: [${f.lang}] ${f.what}: ${f.why}`);
      console.log(`RESULT: ${result.status}`);
    }
    process.exit(result.status === 'PASS' ? 0 : result.status === 'FAIL' ? 1 : 2);
  } catch (e) {
    console.error(`RESULT: CONFIG_ERROR: ${e.message}`);
    process.exit(2);
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
