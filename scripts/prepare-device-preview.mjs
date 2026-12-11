import { cp, mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { SUPABASE_URL } from '../assets/config.js';
import { root, staticFiles } from './build.mjs';

const [mode, outputArg, previewOrigin] = process.argv.slice(2);
const usage = 'Use: node scripts/prepare-device-preview.mjs app <new-directory> or safari <new-directory> <https-preview-origin>';

function httpsOrigin(value, label) {
  const origin = URL.parse(value ?? '');
  if (origin?.protocol !== 'https:' || origin.href !== origin.origin + '/') {
    throw new Error(label + ' must be an HTTPS origin without a path, query, or credentials.');
  }
  return origin;
}

async function createOutput() {
  if (!outputArg) throw new Error(usage);
  const output = path.resolve(outputArg);
  const relative = path.relative(root, output);
  if (relative === '' || (!relative.startsWith('..' + path.sep) && relative !== '..' && !path.isAbsolute(relative))) {
    throw new Error('Choose a new output directory outside the source checkout.');
  }
  await mkdir(output);
  return output;
}

async function prepareApp() {
  const database = httpsOrigin(process.env.PROTEVA_TEST_SUPABASE_URL, 'PROTEVA_TEST_SUPABASE_URL');
  if (!/^[a-z0-9]{20}\.supabase\.co$/.test(database.hostname) || database.port || database.origin === SUPABASE_URL) {
    throw new Error('Use the HTTPS origin of a separate hosted Supabase test project.');
  }
  const key = process.env.PROTEVA_TEST_SUPABASE_PUBLIC_KEY ?? '';
  if (!/^sb_publishable_[A-Za-z0-9_-]+$/.test(key)) throw new Error('Use the test project’s sb_publishable_ key.');

  const output = await createOutput();
  const sources = [...staticFiles, 'api', 'assets', 'device/private-preview', 'lib', 'scripts', 'package.json', 'package-lock.json'];
  for (const name of sources) await cp(path.join(root, name), path.join(output, name), { recursive:true });
  await writeFile(path.join(output,'assets','config.js'),
    'export const PRIVATE_DEVICE_PREVIEW = true;\n' +
    'export const SUPABASE_URL = ' + JSON.stringify(database.origin) + ';\n' +
    'export const SUPABASE_ANON_KEY = ' + JSON.stringify(key) + ';\n');

  const config = JSON.parse(await readFile(path.join(root,'vercel.json'),'utf8'));
  const policy = config.headers[0].headers.find(header => header.key === 'Content-Security-Policy');
  policy.value = policy.value.replace(SUPABASE_URL, database.origin)
    .replace('wss://' + new URL(SUPABASE_URL).host, 'wss://' + database.host);
  config.headers[0].headers.push({ key:'X-Robots-Tag', value:'noindex, nofollow' });
  await writeFile(path.join(output,'vercel.json'), JSON.stringify(config,null,2) + '\n');

  const dashboard = path.join(output,'app.html');
  const html = await readFile(dashboard,'utf8');
  await writeFile(dashboard, html.replace('<p class="nav-label">Your family space</p>',
    '<p class="nav-label">Private device test</p>\n    <a href="/device-pairing.html">Pair a test device</a>'));
  await writeFile(path.join(output,'robots.txt'), 'User-agent: *\nDisallow: /\n');
}

async function prepareSafari() {
  const preview = httpsOrigin(previewOrigin, 'Preview URL');
  const source = path.join(root,'device','safari-warning');
  const manifest = JSON.parse(await readFile(path.join(source,'manifest.json'),'utf8'));
  const output = await createOutput();
  await cp(source, output, { recursive:true });
  const fixture = new URL('/device-test.html#proteva-warning-test', preview);
  manifest.description = 'Sends an explicitly confirmed warning from the private Proteva test page.';
  manifest.content_scripts[0].matches = [preview.origin + fixture.pathname];
  manifest.host_permissions = [preview.origin + '/*'];
  manifest.action = { default_popup:'pairing.html' };
  await writeFile(path.join(output,'manifest.json'),JSON.stringify(manifest,null,2) + '\n');
  await writeFile(path.join(output,'config.js'),
    'globalThis.protevaWarningConfig = Object.freeze(' + JSON.stringify({ fixtureURL:fixture.href, deliver:true }) + ');\n');
}

try {
  if (mode === 'app') await prepareApp();
  else if (mode === 'safari') await prepareSafari();
  else throw new Error(usage);
  console.log('Prepared the private Proteva ' + mode + ' files.');
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
