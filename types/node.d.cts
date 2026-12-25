export * from './index.cjs';
import { CryptoAdapter, ShieldOptions, Shield } from './index.cjs';

/** Native node:crypto adapter: HMAC-SHA256 and timingSafeEqual from the standard library. */
export declare const nodeCrypto: CryptoAdapter;

declare const nodeEntry: {
  readonly nodeCrypto: CryptoAdapter;
  readonly createShield: (options: ShieldOptions) => Shield;
};
export default nodeEntry;
