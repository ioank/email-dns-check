import test from 'node:test';
import assert from 'node:assert/strict';
import { parseSpf, spfFindings, dmarcFindings } from '../src/parse.js';
import { cleanDomain } from '../src/check.js';

test('counts SPF lookups', () => {
  const r = parseSpf('v=spf1 include:_spf.google.com include:spf.protection.outlook.com mx a ip4:1.2.3.4 ~all');
  assert.equal(r.lookups, 4);
  assert.equal(r.all, '~all');
});

test('flags missing and duplicate SPF', () => {
  assert.equal(spfFindings([])[0][0], 'fail');
  assert.equal(spfFindings(['v=spf1 -all', 'v=spf1 ~all'])[0][0], 'fail');
});

test('flags +all', () => {
  assert.equal(spfFindings(['v=spf1 +all'])[0][0], 'fail');
});

test('reads DMARC policy', () => {
  assert.equal(dmarcFindings(['v=DMARC1; p=reject; rua=mailto:x@y.com'])[0][0], 'pass');
  const none = dmarcFindings(['v=DMARC1; p=none']);
  assert.equal(none[0][0], 'warn');
  assert.ok(none.some(([, , t]) => t.includes('rua')));
});

test('cleans domain input', () => {
  assert.equal(cleanDomain('Hi@Example.com'), 'example.com');
  assert.equal(cleanDomain('https://example.com/contact'), 'example.com');
});
