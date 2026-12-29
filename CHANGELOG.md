# Changelog

This project follows [Semantic Versioning](https://semver.org/).

## 1.1.0 - 2026-12-29

### Added

- Koa middleware adapter (`@aarivbuildz/csrfshield/koa`), thanks to Slayerp1.
- Hono middleware adapter (`@aarivbuildz/csrfshield/hono`), thanks to Slayerp1.

### Fixed

- The Express adapter calls `next` exactly once and keeps downstream errors out of the CSRF path (Slayerp1).
- Fail closed when a callback rejects with an empty reason, no reason, or an Express routing word.
- Cookie path, maxAge validation, and clearCookie domain parity hardened.
- CommonJS type declarations now resolve for core, Node, Hono and Koa subpaths.

## 1.0.2 - 2026-12-23

Published from a side commit; see the commit history for details.

## 1.0.1 - 2026-11-28

First stable release.
