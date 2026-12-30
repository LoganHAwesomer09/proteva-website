import { mkdir, copyFile, cp, writeFile } from 'node:fs/promises';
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
