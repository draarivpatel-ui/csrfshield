/*
 * Koa middleware adapter. Koa is not a dependency: the adapter only uses the
 * documented context surface (`ctx.method`, `ctx.url`, `ctx.headers`,
 * `ctx.request.body`, `ctx.append`, `ctx.state`, `ctx.throw`) and runs the
 * existing Node middleware shape from `shield.middleware`.
 */
import { CODE, CsrfShieldError, isSafeMethod } from '../index.mjs';

export function koaCsrf(shield) {
  if (!shield || typeof shield.middleware !== 'function') {
    throw new CsrfShieldError(CODE.INVALID_CONFIG, 'koaCsrf requires a shield from createShield');
  }
  return async function csrfKoaMiddleware(ctx, next) {
    // `getSessionId(req)` receives this view; `req.ctx` is the Koa context.
    const request = {
      method: ctx.method,
      url: ctx.url,
      headers: ctx.headers,
      body: ctx.request ? ctx.request.body : undefined,
      ctx
    };
    const locals = {};
    const response = {
      locals,
      // ctx.append keeps any Set-Cookie values already on the response.
      appendHeader: (name, value) => ctx.append(name, value)
    };
    let failure;
    if (isSafeMethod(String(ctx.method || 'GET').toUpperCase())) {
      // Safe methods: the Node middleware issues or reuses the token cookie.
      await shield.middleware(request, response, (error) => {
        failure = error;
      });
    } else {
      // Unsafe methods: verify the view directly so getSessionId(req) receives
      // `{ method, url, headers, body, ctx }` rather than an internal object.
      try {
        locals.csrfVerified = await shield.verifyRequest(request);
      } catch (error) {
        // A callback may reject with no reason; that must still fail closed.
        failure = error || new CsrfShieldError(CODE.INVALID_TOKEN, 'request verification failed');
      }
    }
    // Duck-typed so ESM and CJS shields are both recognised.
    if (failure && failure.name === 'CsrfShieldError' && typeof failure.code === 'string') {
      ctx.throw(failure.status || 403, failure.code + ': ' + failure.reason, { code: failure.code, expose: failure.status < 500 });
    }
    if (failure) throw failure;
    if (locals.csrfToken !== undefined) ctx.state.csrfToken = locals.csrfToken;
    if (locals.csrfVerified !== undefined) ctx.state.csrfVerified = locals.csrfVerified;
    // Run downstream outside the CSRF check so application errors propagate
    // to Koa unchanged instead of being reported as CSRF failures.
    await next();
  };
}

export default koaCsrf;
