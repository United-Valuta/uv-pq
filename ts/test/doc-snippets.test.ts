// Every ```ts block in the integration docs whose first line is `// tested: <name>` is run here, with `'@united-valuta/uvpq'`
// resolved to this source tree. If a snippet breaks, the docs are wrong: fix the docs, not this test.
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { after, test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const DOCS = ['../../docs/INTEGRATE.md', '../../TLS_INTEGRATION.md', '../../KMS_INTEGRATION.md', '../../ADOPTION_GUIDE.md'];
const tmp = fileURLToPath(new URL('./.doc-snippets/', import.meta.url));
mkdirSync(tmp, { recursive: true });
after(() => rmSync(tmp, { recursive: true, force: true }));

let found = 0;
for (const rel of DOCS) {
  let md: string;
  try { md = readFileSync(new URL(rel, import.meta.url), 'utf8').replace(/\r\n/g, '\n'); } catch { continue; }
  for (const m of md.matchAll(/```ts\n\/\/ tested: ([\w-]+)\n([\s\S]*?)```/g)) {
    found++;
    const [, name, body] = m;
    test(`${rel.replace('../../', '')}: ${name}`, async () => {
      const file = `${tmp}${name}.ts`;
      writeFileSync(file, body!.replace(/from '(?:@united-valuta\/)?uvpq'/g, "from '../../src/index.ts'"));
      await import(pathToFileURL(file).href);
    });
  }
}
test('the docs contain tested snippets', () => assert.ok(found >= 3, `only ${found} tested snippets found`));
