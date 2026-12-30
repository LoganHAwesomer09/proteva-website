export const user={id:'11111111-1111-4111-8111-111111111111',email:'caregiver@example.test',created_at:'2026-06-01T12:00:00Z',aud:'authenticated',role:'authenticated'};
export const person={id:'22222222-2222-4222-8222-222222222222',user_id:user.id,name:'Rose',relationship:'Grandmother',devices:'iPhone, iPad',birth_year:1944,protection_level:'standard',notes:'Set up together on Sunday.',created_at:'2026-06-01T12:00:00Z'};
export function event(id,tag='stopped',resolved=false) {
  return {id:String(id),user_id:user.id,person_id:person.id,text:'Sample event '+id,icon:'shield-check',tag,resolved,created_at:new Date(Date.now()-id*60000).toISOString(),detail_why:'A suspicious request appeared.',detail_did:'The request was stopped in this sample.',detail_actions:'No action needed for this sample.'};
}
export async function setup(page,options={}) {
  const db={user:{...user},people:options.empty?[]:[{...person}],activity:options.empty?[]:[event(1),event(2,'attention'),event(3,'stopped',true)],checks:[],checkerRequests:[],historySaveFail:false,fail:null,writes:0,signupConfirmation:false,checkerFail:false,checkerMalformed:false,waitlistFail:false,signedOut:false,usage:{plan:'free',plan_name:'Free',daily_limit:5,used_today:0,unlimited:false},usageFail:false,interest:[],memberLimit:null,devices:[],allowed:[],siteRequests:[],pairRequests:[],pairResponse:null,plans:[{plan:'free',display_name:'Free',daily_checks:5,monthly_price_cents:null,family_members:1,unlimited:false,devices_per_person:0},{plan:'home',display_name:'Home',daily_checks:25,monthly_price_cents:1000,family_members:2,unlimited:false,devices_per_person:2},{plan:'family',display_name:'Family',daily_checks:50,monthly_price_cents:2000,family_members:5,unlimited:false,devices_per_person:3},{plan:'shield',display_name:'Shield',daily_checks:300,monthly_price_cents:3500,family_members:10,unlimited:true,devices_per_person:5}]};
  const session={access_token:'test-access-token',refresh_token:'test-refresh-token',expires_in:3600,expires_at:Math.floor(Date.now()/1000)+3600,token_type:'bearer',user};
  if (!options.signedOut) await page.addInitScript(({session})=>{
    localStorage.setItem('sb-njjhioejdqjwpeblrewb-auth-token',JSON.stringify(session));
    if (!localStorage.getItem('proteva_theme')) localStorage.setItem('proteva_theme','light');
  },{session});
  await page.route('https://njjhioejdqjwpeblrewb.supabase.co/**',async route=>{
    const req=route.request(),url=new URL(req.url()),method=req.method();
    const headers={'Content-Type':'application/json','Access-Control-Allow-Origin':'*','Access-Control-Expose-Headers':'content-range'};
    const send=(status,body,extra={})=>route.fulfill({status,headers:{...headers,...extra},body:method==='HEAD'?'':JSON.stringify(body)});
    if (url.pathname.includes('/auth/v1/')) {
      if (url.pathname.endsWith('/logout')) { db.signedOut=true; return send(204,null); }
      if (url.pathname.endsWith('/signup')) return send(200,db.signupConfirmation?{user,session:null}:session);
      if (url.pathname.endsWith('/token')) return send(200,{...session,user:db.user});
      if (url.pathname.endsWith('/recover')) return send(200,{});
      return send(200,db.user);
    }
    const table=url.pathname.split('/').pop();
    if (table==='waitlist') { db.writes++; return send(db.waitlistFail?500:201,db.waitlistFail?{message:'Database unavailable'}:[]); }
    if (db.fail && (db.fail===method || db.fail==='ALL')) return send(500,{message:'Simulated failure',code:'XX000'});
    if (table==='get_scam_check_usage') {
      if (db.usageFail) return send(500,{message:'Simulated failure'});
      const reset=new Date(); reset.setUTCHours(24,0,0,0);
      return send(200,[{...db.usage,resets_at:reset.toISOString()}]);
    }
    if (table==='scam_check_plans') return send(200,db.plans);
    if (table==='plan_interest') {
      if (method==='POST') { db.writes++; const {plan}=req.postDataJSON(); if (db.interest.includes(plan)) return send(409,{code:'23505',message:'duplicate'}); db.interest.push(plan); return send(201,null); }
      return send(200,db.interest.map(plan=>({plan})));
    }
    if (table==='set_check_followup') {
      const {check_id,completed}=req.postDataJSON();
      const row=db.checks.find(c=>c.id===check_id && c.user_id===db.user.id);
      if (!row) return send(200,[]);
      db.writes++;
      row.followed_up_at=completed?(row.followed_up_at || new Date().toISOString()):null;
      return send(200,[{id:row.id,followed_up_at:row.followed_up_at}]);
    }
    if (table==='alert_settings') {
      if (method==='POST') { if (db.alertsFail) return send(500,{message:'Simulated failure'}); db.writes++; const body=req.postDataJSON(); db.alerts=body.block_alerts ?? db.alerts; db.weekly=body.weekly_report ?? db.weekly; return send(201,null); }
      return send(200,db.alerts || db.weekly!==undefined?[{block_alerts:db.alerts || 'instant',weekly_report:db.weekly ?? true}]:[]);
    }
    if (table==='allowed_sites') return send(200,db.allowed);
    if (table==='device_installations') return db.devicesFail?send(500,{message:'Simulated failure'}):send(200,db.devices.filter(d=>(url.searchParams.has('person_id')?d.person_id===url.searchParams.get('person_id').slice(3):d.activated_at) && !d.revoked_at));
    let rows=table==='protected_people'?db.people:table==='scam_checks'?db.checks:db.activity;
    let filtered=rows.filter(row=>[...url.searchParams].every(([key,value])=>{
      if (value.startsWith('eq.')) return String(row[key])===value.slice(3);
      if (value.startsWith('gte.')) return row[key]>=value.slice(4);
      return true;
    }));
    if (method==='POST' && table==='protected_people' && Number.isInteger(db.memberLimit) && db.people.length>=db.memberLimit)
      return send(400,{code:'P0001',message:'Your Free plan protects '+db.memberLimit+' loved one.',hint:'family_member_limit',details:null});
    if (method==='POST') {
      db.writes++; const body=req.postDataJSON();
      for (const item of Array.isArray(body)?body:[body]) rows.push({id:crypto.randomUUID(),created_at:new Date().toISOString(),...item});
      return send(201,[{id:rows.at(-1).id}]);
    }
    if (method==='PATCH') { db.writes++; for (const row of filtered) Object.assign(row,req.postDataJSON()); return send(200,filtered); }
    if (method==='DELETE') {
      db.writes++; const ids=new Set(filtered.map(row=>row.id));
      if (table==='protected_people') { db.people=rows.filter(row=>!ids.has(row.id)); db.activity=db.activity.filter(row=>!ids.has(row.person_id)); }
      else db.activity=rows.filter(row=>!ids.has(row.id));
      return send(200,filtered);
    }
    if (url.searchParams.get('order')?.includes('created_at.desc')) filtered.sort((a,b)=>b.created_at.localeCompare(a.created_at));
    const count=filtered.length;
    const offset=Number(url.searchParams.get('offset') || 0),limit=Number(url.searchParams.get('limit') || count);
    filtered=filtered.slice(offset,offset+limit);
    return send(200,filtered,{'content-range':count?'0-'+(count-1)+'/'+count:'*/0'});
  });
  await page.route('**/api/check-scam',async route=>{
    if (!route.request().headers().authorization) throw new Error('Missing bearer auth');
    await new Promise(resolve=>setTimeout(resolve,50));
    db.checkerRequests.push(route.request().postDataJSON());
    if (!db.checkerLimit && !db.checkerFail) db.usage.used_today=Math.min(db.usage.daily_limit,db.usage.used_today+1);
    if (db.checkerLimit) return route.fulfill({status:429,contentType:'application/json',headers:{'Retry-After':db.checkerLimit==='daily'?'30000':'45'},body:JSON.stringify({error:'Limit reached',links:db.links})});
    const result={verdict:'caution',headline:'Verify this independently',why:'This message asks for urgent payment.',whatToDo:'Contact the company through a number you already trust.'};
    let check=null;
    if (!db.checkerFail && !db.checkerMalformed && !db.historySaveFail) {
      check={id:crypto.randomUUID(),user_id:db.user.id,...result,what_to_do:result.whatToDo,snippet:'',person_id:route.request().postDataJSON().person_id || null,followed_up_at:null,was_photo:!!route.request().postDataJSON().image,created_at:new Date().toISOString()};
      db.checks.push(check);
    }
    return route.fulfill({status:db.checkerFail?503:200,contentType:'application/json',body:JSON.stringify(db.checkerFail?{error:'Unavailable'}:db.checkerMalformed?{result:{verdict:'safe',headline:12}}:{result,historySaved:!db.historySaveFail,check,links:db.links})});
  });
  await page.route('**/api/account-delete',async route=>{
    if (!route.request().headers().authorization) throw new Error('Missing bearer auth');
    const {password}=route.request().postDataJSON();
    if (password!=='Example-test-only-42') return route.fulfill({status:403,contentType:'application/json',body:JSON.stringify({error:'That password isn\u2019t right. Your account has not been deleted.'})});
    db.accountDeleted=true;
    return route.fulfill({status:200,contentType:'application/json',body:'{"deleted":true}'});
  });
  await page.route('**/api/device-status',route=>route.fulfill({status:200,contentType:'application/json',body:JSON.stringify({state:db.setupState || 'waiting'})}));
  await page.route('**/api/site-allow',async route=>{
    if (!route.request().headers().authorization) throw new Error('Missing bearer auth');
    const body=route.request().postDataJSON(); db.siteRequests.push(body);
    if (db.siteFail) return route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({error:'We couldn\u2019t save that just now. Please try again.'})});
    if (body.action==='undo') db.allowed=db.allowed.filter(site=>site.id!==body.siteId);
    else { const row=db.activity.find(item=>item.id===body.activityId), host=row.device_event_key.split(' ')[0]; db.allowed.push({id:crypto.randomUUID(),person_id:row.person_id,host}); for (const item of db.activity) if (item.device_event_key?.startsWith(host+' ')) item.resolved=true; }
    return route.fulfill({status:200,contentType:'application/json',body:'{}'});
  });
  await page.route('**/api/device-pair',async route=>{
    if (!route.request().headers().authorization) throw new Error('Missing bearer auth');
    const body=route.request().postDataJSON(); db.pairRequests.push(body);
    if (db.pairResponse) return route.fulfill({status:db.pairResponse.status,contentType:'application/json',body:JSON.stringify(db.pairResponse.body)});
    if (body.action==='rename') { const d=db.devices.find(x=>x.id===body.installationId); if (d) d.label=body.label; return route.fulfill({status:200,contentType:'application/json',body:'{"renamed":true}'}); }
    if (body.action==='remove') { const d=db.devices.find(x=>x.id===body.installationId); if (d) d.revoked_at=new Date().toISOString(); return route.fulfill({status:200,contentType:'application/json',body:'{"removed":true}'}); }
    const expires=new Date(Date.now()+3600000).toISOString();
    const id=crypto.randomUUID();
    db.devices.push({id,person_id:body.personId,label:'iPhone',created_at:new Date().toISOString(),activated_at:null,last_seen_at:null,setup_expires_at:expires});
    return route.fulfill({status:201,contentType:'application/json',body:JSON.stringify({installationId:id,setupUrl:'https://getproteva.com/setup.html#'+'c'.repeat(43),expiresAt:expires})});
  });
  return db;
}
export async function openView(page,view) {
  if (await page.locator('#mobile-menu').isVisible()) await page.locator('#mobile-menu').click();
  await page.locator('.nav-item[data-view="'+view+'"]').click();
  await page.waitForFunction(()=>innerWidth>800 || document.getElementById('sidebar').getBoundingClientRect().right<=0);
}
