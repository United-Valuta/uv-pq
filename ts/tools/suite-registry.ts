// Machine-readable algorithm registry (block C, cryptographic agility): every suite id with its role, name, wire
// format version and membership in the shipped policies, generated from src/suites.ts. Integrators pin ids from this
// file instead of copying tables; a new algorithm gets a NEW id (SPEC.md §3), so a swap never rewrites the format.
// Usage: node tools/suite-registry.ts [--check]   (writes ../SUITE_REGISTRY.json, or fails if it is stale)
import * as fs from 'node:fs';
import * as path from 'node:path';
import { AEAD_NAMES, ALL_SUITES, CAT5_POLICY, CNSA2_POLICY, DEFAULT_POLICY, EU_STRICT_POLICY, KEM_NAMES, KemSuite, SIG_PARAMS, VERSION, type Policy } from '../src/suites.ts';

/** Suites defined in SPEC.md §3 that this TypeScript library refuses (Rust crate only). */
const RUST_ONLY: ReadonlyMap<number, string> = new Map([[KemSuite.FRODO1344_MLKEM1024_P384, 'UVPQ-KEM-FRODO1344-MLKEM1024-P384']]);
/**
 * Membership of the Rust-only suites in the shipped policies OF THE RUST CRATE (Lab R8-4: the TS policies refuse them,
 * so computing it from TS left it empty). Same policy names; Rust's own test tests/registry.rs checks every suite and
 * policy of this file against the crate in both directions, so this list cannot drift silently.
 */
const RUST_ONLY_POLICIES: ReadonlyMap<number, string[]> = new Map([[KemSuite.FRODO1344_MLKEM1024_P384, ['cat5', 'eu-strict', 'all']]]);

const hex = (n: number) => '0x' + n.toString(16).padStart(4, '0');
const policies: [string, Policy][] = [['default', DEFAULT_POLICY], ['cat5', CAT5_POLICY], ['cnsa2', CNSA2_POLICY], ['eu-strict', EU_STRICT_POLICY], ['all', ALL_SUITES]];
const inPolicies = (role: 'kem' | 'sig' | 'aead', id: number) =>
  policies.filter(([, p]) => (role === 'kem' ? p.kem : role === 'sig' ? p.sig : p.aead).includes(id)).map(([n]) => n);

export function registry() {
  const suites = [
    ...[...KEM_NAMES].map(([id, name]) => ({ id: hex(id), role: 'kem', name, implementations: ['rust', 'typescript'], policies: inPolicies('kem', id) })),
    ...[...RUST_ONLY].map(([id, name]) => ({ id: hex(id), role: 'kem', name, implementations: ['rust'], policies: RUST_ONLY_POLICIES.get(id) ?? [] })),
    ...[...SIG_PARAMS].map(([id, p]) => ({ id: hex(id), role: 'sig', name: p.name, implementations: ['rust', 'typescript'], policies: inPolicies('sig', id) })),
    ...[...AEAD_NAMES].map(([id, name]) => ({ id: hex(id), role: 'aead', name, implementations: ['rust', 'typescript'], policies: inPolicies('aead', id) })),
  ].sort((a, b) => a.id.localeCompare(b.id));
  return { registry: 'uvpq-suites', formatVersion: VERSION, rule: 'a changed algorithm or combiner gets a new suite id; ids are never reused', suites };
}

const file = path.join(import.meta.dirname, '..', '..', 'SUITE_REGISTRY.json');
if (import.meta.main) {
  const text = JSON.stringify(registry(), null, 2) + '\n';
  if (process.argv.includes('--check')) {
    if (!fs.existsSync(file) || fs.readFileSync(file, 'utf8') !== text) { console.error('SUITE_REGISTRY.json is stale: run node tools/suite-registry.ts'); process.exit(1); }
    console.log('SUITE_REGISTRY.json is current');
  } else { fs.writeFileSync(file, text); console.log(`wrote ${file}`); }
}
