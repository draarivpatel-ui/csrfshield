import { createShield } from '@aarivbuildz/csrfshield';
import node, { nodeCrypto } from '@aarivbuildz/csrfshield/node';
import honoCsrf from '@aarivbuildz/csrfshield/hono';
import koaCsrf from '@aarivbuildz/csrfshield/koa';

const shield = createShield({ secrets: ['replace-with-at-least-32-random-bytes'], crypto: nodeCrypto });
honoCsrf(shield);
koaCsrf(shield);
const errorClass: typeof import('@aarivbuildz/csrfshield').CsrfShieldError = node.CsrfShieldError;
