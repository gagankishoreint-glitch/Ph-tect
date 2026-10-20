'use strict';
/* Run: node --test browser-extension/tests/guard_core.test.js */
const test = require('node:test');
const assert = require('node:assert');
const core = require('../guard_core.js');

test('official domains are never flagged', () => {
  for (const u of ['https://github.com/login', 'https://www.paypal.com/signin', 'https://accounts.google.com/']) {
    const v = core.localUrlHeuristics(u);
    assert.strictEqual(v.score, 0, u);
    assert.strictEqual(v.official, true);
  }
});

test('lookalikes / typosquats / subdomain tricks are caught offline', () => {
  assert.ok(core.localUrlHeuristics('https://paypa1.com/login').score >= 80);
  assert.ok(core.localUrlHeuristics('https://g00gle.com/accounts').score >= 80);
  assert.ok(core.localUrlHeuristics('https://paypal.com@evil.com/login').score >= 85);
  assert.ok(core.localUrlHeuristics('https://accounts.google.com.security-review.top/signin').score >= 75);
  assert.ok(core.localUrlHeuristics('https://paypal-secure-login.com/').score >= 55);
});

test('structural red flags', () => {
  assert.ok(core.localUrlHeuristics('http://185.220.101.5/login.php').score >= 70);
  assert.ok(core.localUrlHeuristics('https://xn--paypl-5wa.com/').score >= 50);
  assert.strictEqual(core.localUrlHeuristics('https://bit.ly/abc').score, 40);
  assert.ok(core.localUrlHeuristics('https://account-verify.xyz/secure/login').score >= 45);
});

test('ordinary sites stay low', () => {
  assert.ok(core.localUrlHeuristics('https://en.wikipedia.org/wiki/Phishing').score <= 20);
  assert.ok(core.localUrlHeuristics('https://example.com/').score <= 20);
});

test('link text vs href deception is detected', () => {
  const m = core.textHrefMismatch('Verify at www.paypal.com', 'http://paypal-verify.xyz/login');
  assert.ok(m && m.shown === 'paypal.com' && m.real === 'paypal-verify.xyz');
  assert.strictEqual(core.textHrefMismatch('github.com', 'https://github.com/x'), null);
});

test('registrable domain + skeleton helpers', () => {
  assert.strictEqual(core.registrableDomain('a.b.example.co.uk'), 'example.co.uk');
  assert.strictEqual(core.skeleton('paypa1'), 'paypal');
});
