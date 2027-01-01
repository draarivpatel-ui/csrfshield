# Changelog

This project follows [Semantic Versioning](https://semver.org/).

## 1.1.0 - 2026-12-30

### Added

- Koa middleware adapter (`@aarivbuildz/csrfshield/koa`), thanks to Slayerp1.
- Hono middleware adapter (`@aarivbuildz/csrfshield/hono`), thanks to Slayerp1.

### Fixed

- The Web Crypto path no longer exposes a statically resolvable `node:crypto` import to Edge bundlers. Node.js 18 still falls back to Node Web Crypto when `globalThis.crypto` is absent, and a runtime with no secure random source still fails clearly.
- The Next.js route example explicitly selects the Edge runtime it documents.
- The Express adapter calls `next` exactly once and keeps downstream errors out of the CSRF path (Slayerp1).
- Fail closed when a callback rejects with an empty reason, no reason, or an Express routing word.
- `clearCookie` names the `domain` of the cookie. Without it the browser kept a cookie that was set with a domain.
- A cookie `path` without a leading slash and a `maxAge` that is not a number, such as `null`, are refused with `INVALID_CONFIG`. 1.0.2 used `/` and ignored `null`.
- CommonJS type declarations now resolve for core, Node, Hono and Koa subpaths.

## 1.0.2 - 2026-12-23

See the [release](https://github.com/draarivpatel-ui/csrfshield/releases/tag/v1.0.2).

## 1.0.1 - 2026-11-28

First stable release.
