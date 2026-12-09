import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { esm, fixedCrypto, SECRET, ORIGIN } from './helpers.mjs';
import { honoCsrf } from '../src/adapters/hono.mjs';

const require = createRequire(import.meta.url);
const cjsHono = require('../cjs/adapters/hono.cjs');
const deterministic = fixedCrypto();

function shieldFor() {
  return esm.createShield({ secrets: [SECRET], crypto: deterministic, origin: ORIGIN });
}

// Lightweight stand-in for a Hono context: only what the adapter touches.
function contextFor(request) {
  const vars = new Map();
  return { req: { raw: request }, set: (k, v) => vars.set(k, v), get: (k) => vars.get(k) };
}

function postWith(shield, token, extra = {}) {
  return new Request(ORIGIN + '/api/transfer', {
    method: 'POST',
    headers: Object.assign(
      { cookie: shield.serializeCookie(token), origin: ORIGIN, 'sec-fetch-site': 'same-origin', 'x-csrf-token': token },
      extra
    )
  });
}

for (const [label, factory] of [['esm', honoCsrf], ['cjs', cjsHono.honoCsrf]]) {
  test(label + ' Hono: a valid token reaches the handler with the raw Request unchanged', async () => {
    const shield = shieldFor();
    const token = shield.issueToken({}, { sessionId: 'alice', now: 1000000 });
    const request = postWith(shield, token);
    const c = contextFor(request);
    const seen = [];
    const originalWithFetch = shield.withFetch;
    const spy = Object.assign({}, shield, {
      withFetch: (handler, settings) => {
        const wrapped = originalWithFetch(handler, settings);
        return (req, ...rest) => { seen.push(req); return wrapped(req, ...rest); };
      }
    });
    let nextCalls = 0;
    const result = await factory(spy, { sessionId: 'alice', now: 1000001 })(c, async () => { nextCalls += 1; });
    assert.equal(result, undefined);
    assert.equal(nextCalls, 1);
    assert.equal(seen[0], request);
    assert.equal(c.get('csrfVerified').ok, true);
    assert.equal(c.get('csrfVerified').sessionId, 'alice');
  });

  test(label + ' Hono: a CSRF failure returns the structured 403 and skips next()', async () => {
    const shield = shieldFor();
    const token = shield.issueToken({}, { sessionId: 'alice', now: 1000000 });
    const c = contextFor(postWith(shield, token, { 'x-csrf-token': 'tampered' }));
    let nextCalls = 0;
    const response = await factory(shield, { sessionId: 'alice', now: 1000001 })(c, async () => { nextCalls += 1; });
    assert.equal(nextCalls, 0);
    assert.ok(response instanceof Response);
    assert.equal(response.status, 403);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    const body = await response.json();
    assert.equal(typeof body.error, 'string');
    assert.equal(typeof body.message, 'string');
    assert.match(response.headers.get('content-type'), /^application\/json/);
    assert.equal(c.get('csrfVerified'), undefined);
  });

  test(label + ' Hono: a cross-site request is rejected before the handler', async () => {
    const shield = shieldFor();
    const token = shield.issueToken({}, { sessionId: '', now: 1000000 });
    const c = contextFor(postWith(shield, token, { origin: 'https://evil.example.org', 'sec-fetch-site': 'cross-site' }));
    const response = await factory(shield, { sessionId: '', now: 1000001 })(c, async () => assert.fail('next must not run'));
    assert.equal(response.status, 403);
  });

  test(label + ' Hono: settings can be resolved per request from the context', async () => {
    const shield = shieldFor();
    const token = shield.issueToken({}, { sessionId: 'bob', now: 1000000 });
    const c = contextFor(postWith(shield, token));
    c.set('sessionId', 'bob');
    const mw = factory(shield, async (ctx) => ({ sessionId: ctx.get('sessionId'), now: 1000001 }));
    assert.equal(await mw(c, async () => {}), undefined);
    assert.equal(c.get('csrfVerified').sessionId, 'bob');

    const other = contextFor(postWith(shield, token));
    other.set('sessionId', 'mallory');
    const denied = await mw(other, async () => assert.fail('next must not run'));
    assert.equal(denied.status, 403);
  });

  test(label + ' Hono: errors from later handlers propagate instead of becoming 403s', async () => {
    const shield = shieldFor();
    const token = shield.issueToken({}, { sessionId: '', now: 1000000 });
    const c = contextFor(postWith(shield, token));
    await assert.rejects(
      factory(shield, { sessionId: '', now: 1000001 })(c, async () => { throw new Error('downstream'); }),
      /downstream/
    );
  });

  test(label + ' Hono: rejects a missing shield or bad settings', () => {
    for (const bad of [undefined, null, {}, { withFetch: 1 }]) {
      assert.throws(() => factory(bad), (error) => error.code === 'INVALID_CONFIG');
    }
    assert.throws(() => factory(shieldFor(), null), (error) => error.code === 'INVALID_CONFIG');
    assert.throws(() => factory(shieldFor(), 'x'), (error) => error.code === 'INVALID_CONFIG');
  });
}
