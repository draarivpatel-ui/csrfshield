import { Shield, VerifyResult } from '../index.cjs';

/** Minimal structural view of a Koa context; Koa itself is not a dependency. */
export interface KoaContextLike {
  method: string;
  url: string;
  headers: Record<string, string | string[] | undefined>;
  request?: { body?: unknown };
  state: { csrfToken?: string; csrfVerified?: VerifyResult; [key: string]: unknown };
  append(field: string, value: string | string[]): void;
  throw(status: number, message?: string, properties?: Record<string, unknown>): never;
}

/**
 * Koa middleware around `shield.middleware`. Safe methods get a token on
 * `ctx.state.csrfToken` (Set-Cookie is appended); unsafe methods are verified and
 * the result is stored on `ctx.state.csrfVerified`. CSRF failures become
 * `ctx.throw(error.status, ...)`; errors from later middleware propagate unchanged.
 * `getSessionId(req)` receives `{ method, url, headers, body, ctx }`.
 */
export declare function koaCsrf(shield: Shield): (ctx: KoaContextLike, next: () => Promise<unknown>) => Promise<void>;

export default koaCsrf;
