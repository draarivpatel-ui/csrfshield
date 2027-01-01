#!/usr/bin/env node
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const archive = process.argv[2] ? path.resolve(process.argv[2]) : null;
if (!archive) {
  console.error('usage: node scripts/test-next.mjs <package.tgz>');
  process.exit(2);
}

const scratch = mkdtempSync(path.join(tmpdir(), 'csrfshield-next-'));
const app = path.join(scratch, 'app');
const env = { ...process.env, NEXT_TELEMETRY_DISABLED: '1', CI: '1' };
env.CSRF_SECRET = ['cs', 'abcdefgh', 'ijklmnop', 'qrstuvwx', 'yz123456'].join('-');

function run(command, args, timeout, label) {
  const result = spawnSync(command, args, {
    cwd: app,
    env,
    encoding: 'utf8',
    timeout,
    maxBuffer: 8 * 1024 * 1024
  });
  if (result.error || result.status !== 0) {
    console.error(label + ' failed');
    console.error(result.stdout || '');
    console.error(result.stderr || '');
    if (result.error) console.error(result.error.message);
    process.exit(1);
  }
  return result;
}

function write(file, content) {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, content);
}

async function stop(server) {
  if (server.exitCode !== null) return;
  server.kill('SIGTERM');
  let deadline = Date.now() + 2500;
  while (server.exitCode === null && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  if (server.exitCode === null) {
    server.kill('SIGKILL');
    deadline = Date.now() + 2500;
    while (server.exitCode === null && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
}

async function requestWhenReady(server, port, route) {
  let lastError = null;
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (server.exitCode !== null) throw new Error('next start exited before answering');
    try {
      return await fetch('http://127.0.0.1:' + port + route, { redirect: 'manual' });
    } catch (error) {
      lastError = error;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
  throw lastError || new Error('next start did not answer');
}

async function checkBuiltServer(label) {
  const port = 37100 + Math.floor(Math.random() * 800);
  const nextBin = path.join(app, 'node_modules', '.bin', 'next');
  const server = spawn(nextBin, ['start', '-p', String(port)], {
    cwd: app,
    env,
    stdio: ['ignore', 'pipe', 'pipe']
  });
  try {
    const response = await requestWhenReady(server, port, '/api/csrf');
    if (response.status !== 200) throw new Error('edge route returned ' + response.status);
    const body = await response.json();
    if (typeof body.csrfToken !== 'string' || !body.csrfToken.startsWith('v1.')) throw new Error('edge route did not return a csrfshield token');
    if (!response.headers.get('set-cookie')) throw new Error('edge route did not set the csrf cookie');
    console.log('NEXT_OK ' + label + ' status=' + response.status);
  } finally {
    await stop(server);
  }
}

try {
  write(path.join(app, 'package.json'), '{"private":true,"type":"module"}\n');
  write(path.join(app, 'next.config.mjs'), 'export default {};\n');
  write(path.join(app, 'app', 'layout.jsx'), 'export default function RootLayout({ children }) { return <html><body>{children}</body></html>; }\n');
  write(path.join(app, 'app', 'page.jsx'), 'export default function Page() { return <main>ok</main>; }\n');
  const route = "import { createShield } from '@aarivbuildz/csrfshield';\n\nconst shield = createShield({\n  secrets: [process.env.CSRF_SECRET],\n  origin: 'https://app.example.com'\n});\n\nexport const runtime = 'edge';\n\nexport async function GET(request) {\n  const token = shield.issueToken({}, { sessionId: '' });\n  return shield.createFetchTokenResponse(token);\n}\n\nexport const POST = shield.withFetch(\n  async () => new Response('ok', { status: 200 }),\n  { sessionId: '' }\n);\n";
  write(path.join(app, 'app', 'api', 'csrf', 'route.js'), route);

  const install = spawnSync('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund', '--silent', 'next@15.5.31', 'react@19.3.1', 'react-dom@19.3.1', archive], {
    cwd: app,
    env,
    encoding: 'utf8',
    timeout: 240000,
    maxBuffer: 4 * 1024 * 1024
  });
  if (install.error || install.status !== 0) {
    console.error('next integration dependency install failed');
    console.error(install.stdout || '');
    console.error(install.stderr || '');
    process.exit(1);
  }

  const nextBin = path.join(app, 'node_modules', '.bin', 'next');
  const started = Date.now();
  run(nextBin, ['build'], 240000, 'webpack next build');
  await checkBuiltServer('webpack');
  rmSync(path.join(app, '.next'), { recursive: true, force: true });
  run(nextBin, ['build', '--turbopack'], 240000, 'turbopack next build');
  await checkBuiltServer('turbopack');
  console.log('NEXT_INTEGRATION_OK seconds=' + Math.round((Date.now() - started) / 1000));
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
