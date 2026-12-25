import core = require('@aarivbuildz/csrfshield');
import node = require('@aarivbuildz/csrfshield/node');
import hono = require('@aarivbuildz/csrfshield/hono');
import koa = require('@aarivbuildz/csrfshield/koa');

const shield: core.Shield = core.createShield({ secrets: ['replace-with-at-least-32-random-bytes'], crypto: node.nodeCrypto });
hono.honoCsrf(shield);
koa.koaCsrf(shield);
const errorClass: typeof core.CsrfShieldError = node.default.CsrfShieldError;
