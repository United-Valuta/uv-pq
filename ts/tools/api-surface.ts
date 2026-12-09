// Public API surface snapshot (API_STABILITY.md). `node tools/api-surface.ts` prints the current surface;
// `--write` updates ../api/*.txt. test/api-surface.test.ts fails when the code and the snapshot differ, so every API
// change is deliberate: update the snapshot AND add an "API" line to CHANGELOG.md in the same commit.
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const here = (p: string) => fileURLToPath(new URL(p, import.meta.url));

/** Runtime exports (`name: kind`) plus type-only exports (`name: type`), sorted. */
export async function tsSurface(): Promise<string> {
  const mod = await import('../src/index.ts');
  const lines = Object.keys(mod).map((k) => {
    const v = (mod as Record<string, unknown>)[k];
    const kind = typeof v === 'function' ? (/^class\s/.test(Function.prototype.toString.call(v)) ? 'class' : 'function') : typeof v;
    return `${k}: ${kind}`;
  });
  const src = readFileSync(here('../src/index.ts'), 'utf8');
  for (const m of src.matchAll(/export type \{([^}]*)\}/g)) {
    for (const n of m[1]!.split(',').map((s) => s.trim()).filter(Boolean)) lines.push(`${n}: type`);
  }
  return [...new Set(lines)].sort().join('\n') + '\n';
}

/** C ABI: every `uvpq_*` prototype in uvpq.h, whitespace-normalised, sorted. */
export function cSurface(): string {
  const h = readFileSync(here('../../rust/uvpq-ffi/include/uvpq.h'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
  const protos = [...h.matchAll(/^[a-z][\w\s*]*\buvpq_\w+\([^;]*\);/gm)].map((m) => m[0].replace(/\s+/g, ' ').replace(/\( /g, '(').replace(/ \)/g, ')'));
  return protos.sort().join('\n') + '\n';
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const ts = await tsSurface();
  const c = cSurface();
  if (process.argv.includes('--write')) {
    writeFileSync(here('../../api/ts-surface.txt'), ts);
    writeFileSync(here('../../api/c-abi.txt'), c);
  } else process.stdout.write(ts + '\n' + c);
}
