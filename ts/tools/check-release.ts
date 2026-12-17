// Release readiness check (RELEASE.md): one version across npm, crates, pub and Maven; required metadata
// present; publishing guards still in place unless UVPQ_RELEASE=1 (set only in the maintainer-approved release commit).
import * as fs from 'node:fs';

const root = new URL('../../', import.meta.url);
const read = (p: string) => fs.readFileSync(new URL(p, root), 'utf8');
const fail: string[] = [];
const need = (ok: boolean, what: string) => { if (!ok) fail.push(what); };

const pkg = JSON.parse(read('ts/package.json'));
const v = pkg.version as string;
const cargo = (p: string) => read(p);
const versions: Record<string, string | undefined> = {
  'ts/package.json': v,
  'rust/uvpq/Cargo.toml': /^version = "([^"]+)"/m.exec(cargo('rust/uvpq/Cargo.toml'))?.[1],
  'rust/uvpq-ffi/Cargo.toml': /^version = "([^"]+)"/m.exec(cargo('rust/uvpq-ffi/Cargo.toml'))?.[1],
  'rust/uvpq-ffi -> uvpq dependency': /uvpq = \{ path = "\.\.\/uvpq", version = "=([^"]+)" \}/.exec(cargo('rust/uvpq-ffi/Cargo.toml'))?.[1],
  'dart/uvpq/pubspec.yaml': /^version: (\S+)/m.exec(read('dart/uvpq/pubspec.yaml'))?.[1],
  'jvm/pom.xml': /<artifactId>uvpq<\/artifactId>\s*<version>([^<]+)<\/version>/.exec(read('jvm/pom.xml'))?.[1],
};
for (const [f, x] of Object.entries(versions)) need(x === v, `${f}: version ${x} != ${v}`);

need(pkg.license === 'Apache-2.0 OR MIT' && !!pkg.repository?.url && pkg.publishConfig?.provenance === true, 'npm: license/repository/provenance');
for (const f of ['rust/uvpq/Cargo.toml', 'rust/uvpq-ffi/Cargo.toml']) {
  const s = cargo(f);
  for (const k of ['license', 'description', 'repository', 'homepage', 'readme', 'rust-version']) need(new RegExp(`^${k} = `, 'm').test(s), `${f}: ${k}`);
}
const pub = read('dart/uvpq/pubspec.yaml');
for (const k of ['description', 'homepage', 'repository', 'issue_tracker']) need(new RegExp(`^${k}: `, 'm').test(pub), `pubspec: ${k}`);
const pom = read('jvm/pom.xml');
for (const t of ['<licenses>', '<scm>', '<developers>', '<description>', 'cyclonedx-maven-plugin']) need(pom.includes(t), `pom: ${t}`);
for (const f of ['LICENSE', 'NOTICE', 'ts/LICENSE', 'ts/NOTICE']) need(fs.existsSync(new URL(f, root)), `missing ${f}`);

// Words the canon forbids in package descriptions.
for (const [f, s] of [['npm', pkg.description], ['crate', cargo('rust/uvpq/Cargo.toml')], ['pub', pub], ['pom', pom]] as const)
  need(!/quantum-proof|certified|validated|unbreakable/i.test(s), `${f}: forbidden claim`);

// A release is approved for exactly the version in RELEASE_APPROVED (committed in the approved release commit).
const approved = fs.existsSync(new URL('RELEASE_APPROVED', root)) && read('RELEASE_APPROVED').trim() === v;
if (process.env.UVPQ_RELEASE !== '1' && !approved) {
  need(/^publish = false/m.test(cargo('rust/uvpq/Cargo.toml')) && /^publish = false/m.test(cargo('rust/uvpq-ffi/Cargo.toml')), 'crates: publish guard removed without UVPQ_RELEASE=1');
  need(/^publish_to: none/m.test(pub), 'pub: publish guard removed without UVPQ_RELEASE=1');
  need(read('python/pyproject.toml').includes('Private :: Do Not Upload'), 'pypi: upload guard removed without UVPQ_RELEASE=1');
}

if (fail.length) { console.error('release check FAILED:\n  ' + fail.join('\n  ')); process.exit(1); }
console.log(`release check ok: ${v} in npm, crates (2), pub, Maven; metadata complete; ${approved ? 'release approved for this version' : 'publish guards in place'}`);
