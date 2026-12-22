import { test } from 'node:test';
import assert from 'node:assert/strict';
import { esm, cjs, fixedCrypto, SECRET, ORIGIN } from './helpers.mjs';

// Express 4 and Express 5 call middleware the same way: (req, res, next).
// Express 5 additionally routes a rejected promise from a handler to the error
// path. These tests pin the contract the middleware relies on, without
// depending on the express package.

const deterministic = fixedCrypto();

for (const [label, mod] of [['ESM', esm], ['CJS', cjs]]) {
  const makeShield = () => mod.createShield({ secrets: [SECRET], crypto: deterministic, origin: ORIGIN, getSessionId: () => 'alice' });

  const validPost = (shield) => {
    const token = shield.issueToken({}, { sessionId: 'alice' });
    return { method: 'POST', headers: { cookie: shield.serializeCookie(token), origin: ORIGIN, 'sec-fetch-site': 'same-origin' }, body: { _csrf: token }, sessionId: 'alice' };
  };

  test(`${label}: appendHeader is preferred over setHeader when both exist`, async () => {
    const calls = [];
    const response = {
      appendHeader(name, value) { calls.push(['append', name, value]); },
      setHeader(name, value) { calls.push(['set', name, value]); },
      getHeader() { return undefined; },
      locals: {}
    };
    await makeShield().middleware({ method: 'GET', headers: {} }, response, () => {});
    assert.equal(calls.length, 1);
    assert.equal(calls[0][0], 'append');
    assert.equal(calls[0][1], 'Set-Cookie');
    assert.match(calls[0][2], /^__Host-csrf=v1\./);
  });

  test(`${label}: setHeader fallback sets a single cookie when none is present`, async () => {
    const headers = {};
    const response = { setHeader(name, value) { headers[name] = value; }, getHeader(name) { return headers[name]; }, locals: {} };
    await makeShield().middleware({ method: 'GET', headers: {} }, response, () => {});
    assert.equal(typeof headers['Set-Cookie'], 'string');
    assert.match(headers['Set-Cookie'], /^__Host-csrf=v1\./);
  });

  test(`${label}: a response without header methods still reaches next`, async () => {
    let calls = 0;
    await makeShield().middleware({ method: 'GET', headers: {} }, { locals: {} }, (error) => { assert.equal(error, undefined); calls += 1; });
    assert.equal(calls, 1);
  });

  test(`${label}: a CSRF failure reaches next once, as a typed CsrfShieldError`, async () => {
    const forwarded = [];
    await makeShield().middleware({ method: 'POST', headers: { origin: ORIGIN }, body: {}, sessionId: 'alice' }, { locals: {} }, (error) => { forwarded.push(error); });
    assert.equal(forwarded.length, 1);
    assert.ok(forwarded[0] instanceof mod.CsrfShieldError);
    assert.equal(forwarded[0].code, mod.CODE.MISSING_COOKIE);
  });

  for (const reason of [undefined, null, false, 0, '', 'route', 'router']) {
    test(`${label}: an app callback that rejects with ${JSON.stringify(reason)} still fails closed`, async () => {
      const shield = mod.createShield({ secrets: [SECRET], crypto: deterministic, origin: () => Promise.reject(reason), getSessionId: () => 'alice' });
      const forwarded = [];
      await shield.middleware({ method: 'POST', headers: { origin: 'https://evil.example' }, body: {}, sessionId: 'alice' }, { locals: {} }, (error) => { forwarded.push(error); });
      assert.equal(forwarded.length, 1);
      assert.ok(forwarded[0] instanceof mod.CsrfShieldError);
      assert.equal(forwarded[0].code, mod.CODE.INVALID_TOKEN);
    });
  }

  for (const [kind, request] of [['safe', () => ({ method: 'GET', headers: {} })], ['verified unsafe', null]]) {
    test(`${label}: an error thrown downstream of a ${kind} request is not re-sent to next as a CSRF error`, async () => {
      const shield = makeShield();
      const appError = new Error('handler failed');
      let calls = 0;
      const req = request ? request() : validPost(shield);
      await assert.rejects(
        shield.middleware(req, { locals: {} }, () => { calls += 1; throw appError; }),
        (error) => error === appError
      );
      assert.equal(calls, 1, 'next must be called exactly once');
    });

    test(`${label}: a rejected promise downstream of a ${kind} request propagates unchanged`, async () => {
      const shield = makeShield();
      const appError = new Error('async handler failed');
      let calls = 0;
      const req = request ? request() : validPost(shield);
      await assert.rejects(
        shield.middleware(req, { locals: {} }, () => { calls += 1; return Promise.reject(appError); }),
        (error) => error === appError
      );
      assert.equal(calls, 1);
    });
  }
}
