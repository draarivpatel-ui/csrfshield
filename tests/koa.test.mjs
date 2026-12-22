import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { esm, fixedCrypto, SECRET, ORIGIN } from './helpers.mjs';
import { koaCsrf } from '../src/adapters/koa.mjs';

const require = createRequire(import.meta.url);
const cjsKoa = require('../cjs/adapters/koa.cjs');
const deterministic = fixedCrypto();

function shieldFor(overrides = {}) {
  return esm.createShield(Object.assign({
    secrets: [SECRET],
    crypto: deterministic,
    origin: ORIGIN,
    getSessionId: (req) => (req.ctx && req.ctx.state.sessionId) || ''
  }, overrides));
}

// Lightweight Koa context double: only the surface the adapter touches.
function contextFor({ method = 'GET', url = '/', headers = {}, body, setCookie } = {}) {
  const responseHeaders = new Map();
  if (setCookie !== undefined) responseHeaders.set('set-cookie', setCookie);
  return {
    method,
    url,
    headers,
    request: { body },
    state: {},
    responseHeaders,
    append(field, value) {
      const key = field.toLowerCase();
      const prev = responseHeaders.get(key);
      const next = [].concat(prev === undefined ? [] : prev, value);
      responseHeaders.set(key, next.length === 1 ? next[0] : next);
    },
    throw(status, message, properties) {
      const error = new Error(message);
      error.status = status;
      Object.assign(error, properties);
      throw error;
    }
  };
}

function cookiePair(setCookie) {
  return String(setCookie).split(';', 1)[0];
}

for (const [label, factory] of [['esm', koaCsrf], ['cjs', cjsKoa.koaCsrf]]) {
  test(label + ' Koa: GET issues a token and appends Set-Cookie without dropping existing cookies', async () => {
    const shield = shieldFor();
    const ctx = contextFor({ setCookie: 'theme=dark; Path=/' });
    let nextCalls = 0;
    await factory(shield)(ctx, async () => { nextCalls += 1; });
    assert.equal(nextCalls, 1);
    assert.equal(typeof ctx.state.csrfToken, 'string');
    const cookies = ctx.responseHeaders.get('set-cookie');
    assert.ok(Array.isArray(cookies));
    assert.equal(cookies.length, 2);
    assert.equal(cookies[0], 'theme=dark; Path=/');
    assert.match(cookies[1], new RegExp('^' + shield.cookie.name + '='));
  });

  test(label + ' Koa: POST with a valid token reaches next() with csrfVerified set', async () => {
    const shield = shieldFor();
    const get = contextFor();
    get.state.sessionId = 'alice';
    await factory(shield)(get, async () => {});
    const token = get.state.csrfToken;

    const post = contextFor({
      method: 'POST',
      url: '/transfer',
      headers: { cookie: cookiePair(get.responseHeaders.get('set-cookie')), origin: ORIGIN, 'sec-fetch-site': 'same-origin', 'x-csrf-token': token }
    });
    post.state.sessionId = 'alice';
    let nextCalls = 0;
    await factory(shield)(post, async () => { nextCalls += 1; });
    assert.equal(nextCalls, 1);
    assert.equal(post.state.csrfVerified.ok, true);
    assert.equal(post.state.csrfVerified.sessionId, 'alice');
  });

  test(label + ' Koa: the token can come from ctx.request.body', async () => {
    const shield = shieldFor();
    const get = contextFor();
    await factory(shield)(get, async () => {});
    const token = get.state.csrfToken;
    const post = contextFor({
      method: 'POST',
      headers: { cookie: cookiePair(get.responseHeaders.get('set-cookie')), origin: ORIGIN, 'sec-fetch-site': 'same-origin' },
      body: { [shield.bodyField]: token }
    });
    await factory(shield)(post, async () => {});
    assert.equal(post.state.csrfVerified.ok, true);
  });

  test(label + ' Koa: a missing token becomes ctx.throw(403) and next() is not called', async () => {
    const shield = shieldFor();
    const ctx = contextFor({ method: 'POST', headers: { origin: ORIGIN, 'sec-fetch-site': 'same-origin' } });
    await assert.rejects(
      factory(shield)(ctx, async () => assert.fail('next must not run')),
      (error) => error.status === 403 && typeof error.code === 'string' && error.expose === true
    );
    assert.equal(ctx.state.csrfVerified, undefined);
  });

  test(label + ' Koa: a cross-site POST is rejected with 403', async () => {
    const shield = shieldFor();
    const ctx = contextFor({ method: 'POST', headers: { origin: 'https://evil.example.org', 'sec-fetch-site': 'cross-site' } });
    await assert.rejects(
      factory(shield)(ctx, async () => assert.fail('next must not run')),
      (error) => error.status === 403
    );
  });

  test(label + ' Koa: application errors from later middleware propagate unchanged', async () => {
    const shield = shieldFor();
    const ctx = contextFor();
    const appError = new Error('downstream');
    await assert.rejects(factory(shield)(ctx, async () => { throw appError; }), (error) => error === appError);
  });

  test(label + ' Koa: a non-CSRF error from getSessionId is rethrown, not mapped to 403', async () => {
    const boom = new Error('session store down');
    const shield = shieldFor({ getSessionId: () => { throw boom; } });
    const ctx = contextFor({ method: 'POST', headers: { origin: ORIGIN, 'sec-fetch-site': 'same-origin', 'x-csrf-token': 'x' } });
    await assert.rejects(factory(shield)(ctx, async () => assert.fail('next must not run')), (error) => error === boom);
  });

  test(label + ' Koa: a verification callback that rejects with no reason still fails closed', async () => {
    const shield = shieldFor({ origin: () => Promise.reject() });
    const ctx = contextFor({ method: 'POST', headers: { origin: ORIGIN, 'sec-fetch-site': 'same-origin', 'x-csrf-token': 'x' } });
    await assert.rejects(
      factory(shield)(ctx, async () => assert.fail('next must not run')),
      (error) => error.status === 403 && error.code === 'INVALID_TOKEN'
    );
  });

  test(label + ' Koa: rejects a missing shield', () => {
    for (const bad of [undefined, null, {}, { middleware: 1 }]) {
      assert.throws(() => factory(bad), (error) => error.code === 'INVALID_CONFIG');
    }
  });
}
