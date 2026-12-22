'use strict';

/* Hono middleware adapter (CommonJS). Mirrors src/adapters/hono.mjs. */
const { CODE, CsrfShieldError } = require('../index.cjs');

function honoCsrf(shield, settings = {}) {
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
    return guarded(c.req.raw);
  };
}

module.exports = { honoCsrf };
module.exports.default = honoCsrf;
