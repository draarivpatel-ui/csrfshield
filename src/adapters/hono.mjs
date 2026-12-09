/*
 * Hono middleware adapter. Hono is not a dependency: the middleware only uses
 * `c.req.raw` (the standard Fetch Request) and `next()`, and hands the request
 * to `shield.withFetch` unchanged, so verification is the Fetch runtime path.
 */
import { CODE, CsrfShieldError } from '../index.mjs';

/**
 * @param shield A shield from `createShield`.
 * @param settings Verify settings, or a function `(c) => settings` resolved per
 *   request (for example to read the session ID from the Hono context).
 */
export function honoCsrf(shield, settings = {}) {
  if (!shield || typeof shield.withFetch !== 'function') {
    throw new CsrfShieldError(CODE.INVALID_CONFIG, 'honoCsrf requires a shield from createShield');
  }
  if (settings === null || (typeof settings !== 'object' && typeof settings !== 'function')) {
    throw new CsrfShieldError(CODE.INVALID_CONFIG, 'honoCsrf settings must be an object or a function');
  }
  return async function csrfHonoMiddleware(c, next) {
    const resolved = typeof settings === 'function' ? await settings(c) : settings;
    const guarded = shield.withFetch(async (_request, verified) => {
      if (typeof c.set === 'function') c.set('csrfVerified', verified);
      await next();
      return undefined;
    }, resolved);
    // A CSRF failure returns the structured 403 Response, which Hono sends
    // without running later handlers. On success the result is undefined and
    // Hono keeps the response produced downstream. Errors from later handlers
    // propagate unchanged.
    return guarded(c.req.raw);
  };
}

export default honoCsrf;
