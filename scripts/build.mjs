import { mkdir, copyFile, cp, writeFile, readFile, readdir } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { downloadScamList, SCAM_LIST_SOURCE } from '../resolver/scam-list.js';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
export const root=fileURLToPath(new URL('../',import.meta.url));
export async function build() {
  const output=path.join(root,'dist');
  await mkdir(output,{recursive:true});
  const files=['index.html','app.html','me.html','setup.html','scam-test.html','manifest.json','robots.txt','favicon.ico','favicon-64.png','apple-touch-icon.png','icon-192.png','icon-512.png','proteva-logo.png'];
  for (const file of files) await copyFile(path.join(root,file),path.join(output,file));
  await cp(path.join(root,'assets'),path.join(output,'assets'),{recursive:true});
  await versionAssets(output,files.filter(file=>file.endsWith('.html')));
  await mkdir(path.join(output,'vendor'),{recursive:true});
  await copyFile(path.join(root,'node_modules/lucide/dist/umd/lucide.min.js'),path.join(output,'vendor/lucide.min.js'));
  await copyFile(path.join(root,'node_modules/@supabase/supabase-js/dist/umd/supabase.js'),path.join(output,'vendor/supabase.js'));
  // Loaded on demand by the scam checker's instant link preview.
  await copyFile(path.join(root,'node_modules/tldts/dist/index.esm.min.js'),path.join(output,'vendor/tldts.esm.min.js'));
  // Loaded on demand to show a setup link as a QR code.
  await copyFile(path.join(root,'node_modules/qrcode-generator/dist/qrcode.mjs'),path.join(output,'vendor/qrcode.esm.js'));
  await writeFile(path.join(output,'device-blocklist.txt'),await scamList());
  return output;
}
// Adds ?v=<fingerprint> to every /assets script and stylesheet, in the pages and between the
// scripts themselves. After an update a browser then can't pair a new page with an old
// saved script. All files share one fingerprint, so each module is loaded only once.
async function versionAssets(output,pages) {
  const folder=path.join(output,'assets'), hash=createHash('sha256');
  const names=(await readdir(path.join(root,'assets'))).filter(name=>/\.(js|css)$/.test(name)).sort();
  for (const name of names) hash.update(name).update(await readFile(path.join(root,'assets',name)));
  const version='?v='+hash.digest('hex').slice(0,10);
  for (const name of names.filter(name=>name.endsWith('.js'))) {
    const file=path.join(folder,name), code=await readFile(file,'utf8');
    await writeFile(file,code.replace(/(from\s*|import\()'(\.\/[\w-]+\.js)'/g,(_,start,url)=>start+"'"+url+version+"'"));
  }
  for (const page of pages) {
    const file=path.join(output,page), html=await readFile(file,'utf8');
    await writeFile(file,html.replace(/((?:src|href)="\/assets\/[^"?]+\.(?:js|css))"/g,(_,url)=>url+version+'"'));
  }
}
// The scam-site filter's list (resolver/policy.js). Downloaded on Vercel builds, or locally
// with PROTEVA_FETCH_BLOCKLIST=1; otherwise only a header is written, so local builds and
// tests stay fast and offline. A failed download never fails the build.
async function scamList() {
  const header='# Proteva scam-site list. Source: '+SCAM_LIST_SOURCE+'\n';
  if (!process.env.VERCEL && process.env.PROTEVA_FETCH_BLOCKLIST!=='1') return header;
  try {
    const text=await downloadScamList();
    console.log('Scam-site list downloaded ('+Math.round(text.length/1e6)+' MB).');
    return header+text;
  } catch (error) {
    console.warn('Scam-site list download failed; the filter will fetch it at runtime instead. '+error.message);
    return header;
  }
}
if (process.argv[1] && path.resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
  await build();
  console.log('Built Proteva static pages and pinned browser dependencies into dist/.');
}
