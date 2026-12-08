// UV-PQ file tool: streaming seal/open of files of any size (SPEC §6.2), and key generation.
// Same flags as the Rust example (rust/uvpq/examples/stream.rs), so CI can mix the two.
//
//   node tools/uvpq-file.ts keygen --profile long-lived|interactive --out <prefix>
//        writes <prefix>.pk (encoded KEM public key) and <prefix>.sk (encoded KEM secret key, mode 0600)
//   node tools/uvpq-file.ts seal --context <ctx> --to <a.pk> [--to <b.pk> ...] --in <file|-> --out <file>
//   node tools/uvpq-file.ts open --context <ctx> --key <a.sk> [--key <b.sk> ...] --in <file> --out <file>
//   node tools/uvpq-file.ts kids --in <key.pk|key.sk>   (prints suite and kid, hex)
//
// Envelopes are v2 (key-committing) and unsigned. `open` writes <out> only after every record
// authenticated and the final record was seen; on any error nothing is left at <out>.
// The .sk file is an UNPROTECTED secret key: for test/LAB use, or keep it on an offline medium.
import { readFileSync, writeFileSync } from 'node:fs';
import * as uv from '../src/index.ts';

function args(argv: string[]): Map<string, string[]> {
  const m = new Map<string, string[]>();
  for (let i = 0; i < argv.length; i += 2) {
    const k = argv[i];
    if (!k.startsWith('--') || i + 1 >= argv.length) throw new Error(`bad argument: ${k}`);
    m.set(k.slice(2), [...(m.get(k.slice(2)) ?? []), argv[i + 1]]);
  }
  return m;
}
function one(m: Map<string, string[]>, k: string): string {
  const v = m.get(k);
  if (!v || v.length !== 1) throw new Error(`--${k} is required once`);
  return v[0];
}
function many(m: Map<string, string[]>, k: string): string[] {
  const v = m.get(k);
  if (!v || v.length === 0) throw new Error(`--${k} is required`);
  return v;
}

async function main(): Promise<void> {
  const [cmd, ...rest] = process.argv.slice(2);
  const m = args(rest);
  switch (cmd) {
    case 'keygen': {
      const profile = one(m, 'profile');
      if (profile !== uv.Profile.LONG_LIVED && profile !== uv.Profile.INTERACTIVE) throw new Error('--profile long-lived|interactive');
      const sk = uv.generateKemKeyForProfile(profile);
      const out = one(m, 'out');
      writeFileSync(`${out}.pk`, uv.encodePublicKey(sk.publicKey), { flag: 'wx' });
      writeFileSync(`${out}.sk`, uv.encodeSecretKey(sk), { flag: 'wx', mode: 0o600 });
      console.log(`suite 0x${sk.suite.toString(16).padStart(4, '0')} kid ${sk.publicKey.kid.toString('hex')}`);
      return;
    }
    case 'seal': {
      const recipients = many(m, 'to').map((f) => uv.decodePublicKey(readFileSync(f), uv.Kind.KemPublicKey));
      const input = one(m, 'in');
      await uv.sealFile(input === '-' ? process.stdin : input, one(m, 'out'), { context: one(m, 'context'), recipients });
      return;
    }
    case 'open': {
      const keys = many(m, 'key').map((f) => uv.decodeSecretKey(readFileSync(f), uv.Kind.KemSecretKey));
      await uv.openFile(one(m, 'in'), one(m, 'out'), { context: one(m, 'context'), keys });
      return;
    }
    case 'kids': {
      const b = readFileSync(one(m, 'in'));
      let pk: uv.PublicKey;
      try {
        pk = uv.decodePublicKey(b, uv.Kind.KemPublicKey);
      } catch {
        pk = uv.decodeSecretKey(b, uv.Kind.KemSecretKey).publicKey;
      }
      console.log(`suite 0x${pk.suite.toString(16).padStart(4, '0')} kid ${pk.kid.toString('hex')}`);
      return;
    }
    default:
      throw new Error('usage: uvpq-file.ts keygen|seal|open|kids ... (see header)');
  }
}

main().catch((e: unknown) => {
  console.error(`uvpq-file: ${(e as Error).message ?? String(e)}`);
  process.exit(1);
});
