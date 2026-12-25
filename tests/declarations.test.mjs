import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const pkg = require('../package.json');
const read = (file) => readFileSync(new URL('../' + file, import.meta.url), 'utf8');

for (const [path, entry] of Object.entries(pkg.exports)) {
  test(`import and require expose matching declarations for ${path}`, async () => {
    const name = pkg.name + path.slice(1);
    const esm = await import(name);
    const cjs = require(name);
    assert.deepEqual(Object.keys(esm).sort(), Object.keys(cjs).sort());
    assert.equal(read(entry.require.types), read(entry.import.types).replaceAll('index.js', 'index.cjs'));
  });
}
