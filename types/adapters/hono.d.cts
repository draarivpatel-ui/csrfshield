import { Shield, VerifyResult, VerifySettings } from '../index.cjs';

/** Minimal structural view of a Hono context; Hono itself is not a dependency. */
export interface HonoContextLike {
  req: { raw: Request };
  set?(key: 'csrfVerified', value: VerifyResult): void;
  get(key: string): any;
}

/**
 * Hono middleware that verifies the raw Fetch `Request` with `shield.withFetch`.
 * Returns the structured 403 `Response` on a CSRF failure; otherwise calls `next()`
 * and stores the result as `c.get('csrfVerified')`.
 */
export declare function honoCsrf(
  shield: Shield,
  settings?: VerifySettings | ((c: HonoContextLike) => VerifySettings | Promise<VerifySettings>)
): (c: HonoContextLike, next: () => Promise<void>) => Promise<Response | undefined>;

export default honoCsrf;
