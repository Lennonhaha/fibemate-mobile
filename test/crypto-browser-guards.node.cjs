'use strict';

/**
 * Regression tests for the CommonJS guard in the SM3/SM4 browser bundles.
 *
 * Comparing `typeof module` with the undefined value instead of the string
 * 'undefined' is always true and throws ReferenceError in browsers where
 * `module` does not exist. PR #128 fixed both bundles; these tests exercise
 * the browser path (no module global) and the CommonJS export path.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.join(__dirname, '..');

const BUNDLES = [
  { file: 'sm3-browser.js', globalName: 'SM3Hash' },
  { file: 'sm4-browser.js', globalName: 'SM4GCM' }
];

function readBundle(file) {
  return fs.readFileSync(path.join(ROOT, 'src', 'crypto', file), 'utf8');
}

function runBundle(source, { withModule = false } = {}) {
  const window = {};
  const context = {
    window,
    crypto: {
      getRandomValues(buf) {
        for (let i = 0; i < buf.length; i++) buf[i] = (i * 37 + 11) % 256;
        return buf;
      }
    },
    TextEncoder,
    TextDecoder
  };
  if (withModule) context.module = { exports: {} };
  vm.runInNewContext(source, context, { filename: 'bundle.js' });
  return { window, module: context.module };
}

for (const { file, globalName } of BUNDLES) {
  test(`${file}: loads without a CommonJS module global`, () => {
    const { window } = runBundle(readBundle(file));
    assert.equal(typeof window[globalName], 'object');
    assert.equal(typeof window[globalName].selftest, 'function');
    const result = window[globalName].selftest();
    assert.equal(result.ok, true, result.err);
  });

  test(`${file}: still exports via module.exports when CommonJS exists`, () => {
    const { window, module } = runBundle(readBundle(file), { withModule: true });
    assert.equal(typeof window[globalName], 'object');
    assert.equal(module.exports, window[globalName]);
    const result = module.exports.selftest();
    assert.equal(result.ok, true, result.err);
  });
}

test('static: both bundles compare typeof against the string undefined', () => {
  for (const { file } of BUNDLES) {
    const src = readBundle(file);
    assert.ok(src.includes("typeof module !== 'undefined'"), `${file}: missing valid typeof guard`);
    assert.equal(
      /typeof\s+module\s*!==\s*undefined\b/.test(src),
      false,
      `${file}: invalid typeof guard`
    );
  }
});

test('negative control: old typeof form fails in a browser-like context', () => {
  for (const { file } of BUNDLES) {
    const oldSource = readBundle(file).replace(
      "typeof module !== 'undefined'",
      'typeof module!==undefined'
    );
    assert.ok(oldSource.includes('typeof module!==undefined'), `${file}: replacement did not apply`);
    assert.throws(
      () => runBundle(oldSource),
      (err) => err && err.name === 'ReferenceError',
      `${file}: old guard should throw ReferenceError`
    );
  }
});
