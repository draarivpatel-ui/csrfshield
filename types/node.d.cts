export * from './index.cjs';
import core, { CryptoAdapter } from './index.cjs';

/** Native node:crypto adapter: HMAC-SHA256 and timingSafeEqual from the standard library. */
export declare const nodeCrypto: CryptoAdapter;

declare const nodeEntry: Omit<typeof core, 'nodeCrypto'> & {
  readonly nodeCrypto: CryptoAdapter;
};
export default nodeEntry;
