import { mkdir, copyFile, cp } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import * as project from '../assets/config.js';
export const root=fileURLToPath(new URL('../',import.meta.url));
export const staticFiles=['index.html','app.html','me.html','manifest.json','robots.txt','favicon.ico','favicon-64.png','apple-touch-icon.png','icon-192.png','icon-512.png','proteva-logo.png'];
export async function build() {
  const output=path.join(root,'dist');
  await mkdir(output,{recursive:true});
  for (const file of staticFiles) await copyFile(path.join(root,file),path.join(output,file));
  await cp(path.join(root,'assets'),path.join(output,'assets'),{recursive:true});
  if (project.PRIVATE_DEVICE_PREVIEW) {
    const preview=path.join(root,'device','private-preview');
    for (const file of ['device-pairing.html','device-test.html']) await copyFile(path.join(preview,file),path.join(output,file));
    for (const file of ['device-pairing.js','device-preview.css']) await copyFile(path.join(preview,file),path.join(output,'assets',file));
  }
  await mkdir(path.join(output,'vendor'),{recursive:true});
  await copyFile(path.join(root,'node_modules/lucide/dist/umd/lucide.min.js'),path.join(output,'vendor/lucide.min.js'));
  await copyFile(path.join(root,'node_modules/@supabase/supabase-js/dist/umd/supabase.js'),path.join(output,'vendor/supabase.js'));
  return output;
}
if (process.argv[1] && path.resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
  await build();
  console.log('Built Proteva static pages and pinned browser dependencies into dist/.');
}
