import {pathToFileURL} from 'node:url';
import {SUPABASE_URL, SUPABASE_ANON_KEY} from '../assets/config.js';

// Read-only public checks: no session tokens, family records, or paid AI calls.
export async function checkLive(fetcher=fetch) {
  const checks=[], warnings=[];
  async function check(name,url,options,verify) {
    try {
      const response=await fetcher(url,{...options,signal:AbortSignal.timeout(20000)});
      const ok=await verify(response);
      checks.push({name,ok,status:response.status});
    } catch { checks.push({name,ok:false,status:'unreachable'}); }
  }
  for (const file of ['','app.html','me.html','assets/app.js','assets/followup.js','assets/links-core.js','vendor/tldts.esm.min.js']) {
    await check('Website /'+file,'https://getproteva.com/'+file,{},r=>r.status===200);
  }
  const headers={apikey:SUPABASE_ANON_KEY,'Content-Type':'application/json'};
  await check('Email sign-in service',SUPABASE_URL+'/auth/v1/settings',{headers},async r=>{
    if (r.status!==200) return false;
    const settings=await r.json();
    if (settings.mailer_autoconfirm) warnings.push('Email confirmation is disabled; review before public launch.');
    return settings.external?.email===true;
  });
  for (const table of ['protected_people','activity','scam_checks']) {
    const columns=table==='scam_checks'?'id,person_id,followed_up_at':'id';
    await check('Database '+table,SUPABASE_URL+'/rest/v1/'+table+'?select='+columns+'&limit=0',{headers},async r=>r.status===200 && Array.isArray(await r.json()));
  }
  await check('Plan catalog',SUPABASE_URL+'/rest/v1/scam_check_plans?select=plan',{headers},async r=>{
    if (r.status!==200) return false;
    const plans=await r.json();
    return Array.isArray(plans) && ['free','home','family','shield'].every(p=>plans.some(row=>row.plan===p));
  });
  // A permission error proves the function exists but cannot be called signed out.
  // A missing-function response must fail, not masquerade as protected access.
  await check('Usage function exists and requires sign-in',SUPABASE_URL+'/rest/v1/rpc/get_scam_check_usage',{
    method:'POST',headers,body:'{}'
  },async r=>[401,403].includes(r.status) && (await r.json()).code==='42501');
  for (const endpoint of ['check-scam','generate-threat']) {
    await check('Signed-out '+endpoint,'https://getproteva.com/api/'+endpoint,{
      method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({message:'Synthetic service check. No personal information.'})
    },r=>r.status===401);
  }
  return {checks,warnings};
}

if (process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
  const {checks,warnings}=await checkLive();
  for (const c of checks) console.log(`${c.ok?'PASS':'FAIL'} ${c.name} (${c.status})`);
  for (const warning of warnings) console.log('WARNING '+warning);
  console.log('Does not verify signed-in saves, provider billing, email delivery, or iPhone protection.');
  if (checks.some(c=>!c.ok)) process.exitCode=1;
}
