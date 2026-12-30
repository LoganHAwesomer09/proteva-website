import { SUPABASE_URL, SUPABASE_ANON_KEY } from './config.js';
import { IMAGE_TYPES, MAX_IMAGE_BYTES } from './checker-limits.js';
import { conversationDraft } from './followup.js';
import { SIGNALS } from './link-signals.js';
import { $, escapeHtml as esc, icons, icon, message, busy, toast, initials, empty, loading, dateLabel, errorText } from './ui.js';

const sb = window.supabase?.createClient(SUPABASE_URL, SUPABASE_ANON_KEY);
const state = { user: null, members: [], view: 'dashboard', person: null, epoch: 0, request: 0, signup: false, editing: null, deleting: null, limit: 20, onboardStep: 0, consent: false };
const views = ['dashboard','family','person','history','checker','settings','profile','help'];
const labels = {dashboard:'Overview',family:'Family',person:'Family member',history:'History',checker:'Scam checker',settings:'Settings',profile:'Your profile',help:'Help & support'};
const containers = {dashboard:'dashboard-content',family:'member-list',person:'person-content',history:'history-feed',profile:'profile-content'};
const pending = new Set();
let activeCounts = {};
let protection = null; // person id -> 'on' or 'quiet', or null when it couldn't be loaded
let allowedSites = []; // sites the caregiver allowed: { id, person_id, host }
let allowing = null; // the blocked item in the Allow window
const TEST_SITE = 'scam-test.getproteva.com';
const QUIET_MS = 3*86400000; // matches QUIET_DAYS in lib/alerts.js
const deviceQuiet = device => Date.now()-Date.parse(device.last_seen_at || device.activated_at)>QUIET_MS;
let checkerController;
let checkerImage = null; // { media_type, data } for an attached photo, or null
let photoRevision=0;
let photoLoading=false;
const checkRecords=new Map();
let checkerPeopleRequest=0;
let checkerPeopleLoading=false;
let suggestedPerson='';
const relationshipOptions = '<option value="">Choose a relationship</option>' + ['Mother','Father','Grandmother','Grandfather','Aunt','Uncle','Spouse','Sibling','Friend','Other'].map(x=>'<option>'+x+'</option>').join('');

function scoped(table) {
  if (!state.user) throw new Error('Please sign in.');
  return sb.from(table).select('*').eq('user_id', state.user.id);
}
async function result(query) {
  const value = await query;
  if (value.error) throw value.error;
  return value;
}
async function members() {
  const epoch = state.epoch, request = state.request, rows = [];
  for (let offset = 0; ; offset += 500) {
    const {data} = await result(scoped('protected_people').order('created_at').order('id').range(offset, offset + 499));
    if (epoch !== state.epoch) return [];
    rows.push(...(data || []));
    if (!data || data.length < 500) break;
  }
  if (request === state.request) state.members = rows;
  return rows;
}
async function memberCounts() {
  const epoch=state.epoch, request=state.request, counts={};
  for(let offset=0;;offset+=500) {
    const {data}=await result(sb.from('activity').select('person_id').eq('user_id',state.user.id).eq('resolved',false).order('id').range(offset,offset+499));
    if (epoch!==state.epoch) return;
    for(const row of data || []) if(row.person_id) counts[row.person_id]=(counts[row.person_id] || 0)+1;
    if (!data || data.length<500) break;
  }
  if(request===state.request) activeCounts=counts;
}
// Which loved ones have a protected device. A failed read shows no status rather than a wrong one.
async function loadProtection() {
  const epoch=state.epoch, request=state.request;
  let next=null;
  try {
    const {data,error}=await sb.from('device_installations').select('person_id,activated_at,last_seen_at').is('revoked_at',null).not('activated_at','is',null).limit(1000);
    if (!error) {
      next=new Map();
      for (const device of data || []) if (next.get(device.person_id)!=='on') next.set(device.person_id,deviceQuiet(device)?'quiet':'on');
    }
  } catch { /* Leave the status unknown. */ }
  if (epoch===state.epoch && request===state.request) protection=next;
}
function protectionPill(personId) {
  if (!protection) return '';
  const status=protection.get(personId);
  return status==='on'?'<span class="pill">Protected</span>':status==='quiet'?'<span class="pill attention">Check device</span>':'<span class="pill neutral">Not set up</span>';
}
// Without this list every blocked site simply offers "Allow"; allowing twice is harmless.
async function loadAllowed() {
  const epoch=state.epoch, request=state.request;
  let next=[];
  try {
    const {data,error}=await sb.from('allowed_sites').select('id,person_id,host').eq('user_id',state.user.id).order('host').limit(1000);
    if (!error) next=data || [];
  } catch { /* Offer Allow. */ }
  if (epoch===state.epoch && request===state.request) allowedSites=next;
}
const blockedHost = item => { const host=String(item.device_event_key || '').split(' ')[0]; return host===TEST_SITE?'':host; };
function allowControl(item) {
  const host=blockedHost(item);
  if (!host || !item.person_id) return '';
  if (allowedSites.some(site=>site.person_id===item.person_id && (host===site.host || host.endsWith('.'+site.host)))) return '<span class="pill neutral">Now allowed</span>';
  return '<button class="link-btn" type="button" data-allow="'+esc(item.id)+'" data-host="'+esc(host)+'" data-person-id="'+esc(item.person_id)+'" aria-label="Allow '+esc(host)+'">Allow this site</button>';
}
function allowedHtml(person) {
  const sites=allowedSites.filter(site=>site.person_id===person.id);
  if (!sites.length) return '';
  return '<details class="faq allowed-sites"><summary>Websites you&rsquo;ve allowed ('+sites.length+')</summary><ul>'+sites.map(site=>'<li><span>'+esc(site.host)+'</span><button class="btn btn-quiet" type="button" data-unallow="'+esc(site.id)+'" data-host="'+esc(site.host)+'" aria-label="Block '+esc(site.host)+' again">Block again</button></li>').join('')+'</ul></details>';
}
function openAllow(button) {
  const name=state.members.find(person=>person.id===button.dataset.personId)?.name || 'your loved one';
  allowing={id:button.dataset.allow,host:button.dataset.host,name};
  $('allow-host').textContent=allowing.host;
  $('allow-text').textContent='This website is on a list of known scam sites. Those lists are sometimes wrong. If you allow it, Proteva stops blocking it on '+name+'\u2019s devices only.';
  message('allow-message'); showDialog('allow-dialog');
}
async function siteRequest(body) {
  const {data,error}=await sb.auth.getSession();
  if (error || !data.session) throw new Error('Please sign in again.');
  const response=await fetch('/api/site-allow',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+data.session.access_token},body:JSON.stringify(body)});
  const answer=await response.json().catch(()=>({}));
  if (!response.ok) throw new Error(typeof answer.error==='string'?answer.error:'We couldn\u2019t save that just now. Please try again.');
}
async function confirmAllow() {
  const item=allowing, epoch=state.epoch;
  if (!item || pending.has('allow')) return;
  pending.add('allow'); busy($('allow-dialog'),true); message('allow-message');
  try {
    await siteRequest({action:'allow',activityId:item.id});
    if (epoch!==state.epoch) return;
    busy($('allow-dialog'),false); $('allow-dialog').close();
    toast('Allowed for '+item.name+'. Give it a minute or two, then try the website again.');
    await loadView();
  } catch (error) { if (epoch===state.epoch) message('allow-message',error.message); }
  finally { pending.delete('allow'); busy($('allow-dialog'),false); }
}
async function blockAgain(button) {
  const epoch=state.epoch;
  button.disabled=true;
  try {
    await siteRequest({action:'undo',siteId:button.dataset.unallow});
    if (epoch!==state.epoch) return;
    toast(button.dataset.host+' will be blocked again within a few minutes.');
    await loadView();
  } catch (error) { if (epoch===state.epoch) { toast(error.message); button.disabled=false; } }
}
async function countActivity(tag, since, unresolved = false) {
  let query = sb.from('activity').select('id', {count:'exact', head:true}).eq('user_id',state.user.id);
  if (tag) query = query.eq('tag',tag);
  if (since) query = query.gte('created_at',since);
  if (unresolved) query = query.eq('resolved',false);
  const {count} = await result(query);
  return count ?? 0;
}
async function activity(archived, person) {
  let query = scoped('activity').eq('resolved',archived);
  if (person) query = query.eq('person_id',person);
  const {data} = await result(query.order('created_at',{ascending:false}).order('id',{ascending:false}).range(0,state.limit));
  return {rows:(data || []).slice(0,state.limit), more:(data || []).length > state.limit};
}
function moreButton(more) { return more ? '<button class="btn btn-secondary" data-action="more">Load more activity</button>' : ''; }
function memberHtml(person, compact = false) {
  const open = compact ? 0 : activeCounts[person.id];
  const details = [person.relationship, person.devices || person.device, open ? open+' open activity item'+(open===1?'':'s') : null].filter(Boolean).join(' \u00b7 ') || 'No details added';
  return '<div class="member"><button class="member-main" data-person="'+esc(person.id)+'"><span class="avatar">'+esc(initials(person.name))+'</span><span class="member-info"><strong>'+esc(person.name)+'</strong><small>'+esc(details)+'</small></span></button>' +
    (compact ? icon('chevron-right') : protectionPill(person.id)+'<div class="member-actions"><button class="icon-btn" data-edit="'+esc(person.id)+'" aria-label="Edit '+esc(person.name)+'" title="Edit member">'+icon('pencil')+'</button><button class="icon-btn danger" data-delete="'+esc(person.id)+'" aria-label="Remove '+esc(person.name)+'" title="Remove member">'+icon('trash-2')+'</button></div>')+'</div>';
}
function feedItem(item, archived = false) {
  const person = state.members.find(p=>p.id===item.person_id);
  const details = [['What happened',item.detail_why],['What Proteva did',item.detail_did],['What you can do',item.detail_actions]].filter(([,text])=>text);
  const status = archived ? 'Archived' : item.tag==='stopped' ? 'Handled' : 'Your input';
  const tagClass = archived ? 'neutral' : item.tag==='stopped' ? '' : 'attention';
  return '<article class="feed-item"><div class="feed-row"><span class="event-icon">'+icon(item.tag==='stopped'?'shield-check':'message-circle')+'</span><div class="feed-body"><p class="feed-text">'+esc(item.text)+'</p><p class="feed-meta">'+esc(person?.name || 'Family activity')+' \u00b7 '+esc(dateLabel(item.created_at,archived))+'</p><div class="feed-status"><span class="pill '+tagClass+'">'+status+'</span>'+allowControl(item)+'</div>' +
    (details.length ? '<details><summary>See details</summary><div class="detail">'+details.map(([title,text])=>'<h3>'+title+'</h3><p>'+esc(text)+'</p>').join('')+'</div></details>' : '') +
    '</div>'+(archived?'':'<button class="icon-btn" data-archive="'+esc(item.id)+'" aria-label="Archive '+esc(item.text)+'" title="Archive to history">'+icon('x')+'</button>')+'</div></article>';
}
async function scamChecks(personId) {
  let query=scoped('scam_checks');
  if (personId) query=query.eq('person_id',personId);
  const {data}=await result(query.order('created_at',{ascending:false}).limit(100));
  return data || [];
}
function checkControls(check) {
  checkRecords.set(check.id,check);
  return '<div class="check-controls" data-check-controls="'+esc(check.id)+'"><button class="btn btn-secondary" data-talk="'+esc(check.id)+'">'+icon('message-circle')+'Talk about this</button>'+
    (check.saved===false?'':'<label class="followup-toggle"><input type="checkbox" data-followup="'+esc(check.id)+'" '+(check.followed_up_at?'checked':'')+'>I followed up</label>')+
    '<p class="help-text followup-date">'+(check.followed_up_at?'Followed up '+esc(dateLabel(check.followed_up_at))+'. Assessment unchanged.':'')+'</p></div>';
}
function scamCheckItem(check) {
  const person=state.members.find(p=>p.id===check.person_id);
  const label = check.verdict==='danger' ? 'Likely scam' : check.verdict==='safe' ? 'No obvious warning signs' : 'Caution';
  const tagClass = check.verdict==='danger' ? 'attention' : check.verdict==='safe' ? '' : 'attention';
  const what = check.snippet && check.snippet!=='(photo checked)' ? ('\u201c'+check.snippet+'\u201d') : check.was_photo ? 'A photo was checked' : 'A message was checked';
  const details = [['What we noticed',check.why],['Your next step',check.what_to_do]].filter(([,t])=>t);
  return '<article class="feed-item"><div class="feed-row"><span class="event-icon">'+icon('search-check')+'</span><div class="feed-body"><p class="feed-text">'+esc(check.headline || 'Scam check')+'</p><p class="feed-meta">'+esc(person?.name || 'Not linked to a family member')+' \u00b7 '+esc(what)+' \u00b7 '+esc(dateLabel(check.created_at,true))+'</p><div class="feed-status"><span class="pill '+tagClass+'">'+esc(label)+'</span></div>' +
    (details.length ? '<details><summary>See details</summary><div class="detail">'+details.map(([title,text])=>'<h3>'+title+'</h3><p>'+esc(text)+'</p>').join('')+'</div></details>' : '') +
    checkControls(check)+'</div></div></article>';
}
// Merge archived activity + scam checks into one date-grouped timeline.
function combinedHistoryHtml(activityRows, checkRows) {
  const items = [];
  for (const row of activityRows) items.push({ when: row.created_at, kind:'activity', row });
  for (const c of checkRows) items.push({ when: c.created_at, kind:'check', row:c });
  if (!items.length) return empty('Nothing archived yet', 'Items you archive and scam checks you run will be kept here, organized by date.');
  items.sort((a,b)=> new Date(b.when) - new Date(a.when));
  const groups = new Map();
  for (const it of items) {
    const day = dateLabel(it.when);
    if (!groups.has(day)) groups.set(day, []);
    groups.get(day).push(it);
  }
  return [...groups].map(([day, list])=>'<h2 class="date-header">'+esc(day)+'</h2><div class="feed">'+list.map(it=> it.kind==='check' ? scamCheckItem(it.row) : feedItem(it.row,true)).join('')+'</div>').join('');
}
function memberEmpty() {
  return empty('A place for the people you love', 'Add your first family member when you are ready to set up together.', '<button class="btn btn-primary" data-action="add-member">'+icon('plus')+'Add family member</button>');
}
async function dashboardHtml() {
  const since = new Date(Date.now() - 7*86400000).toISOString();
  const [people, stopped, attention, week, active] = await Promise.all([members(),countActivity('stopped'),countActivity('attention',null,true),countActivity('stopped',since),activity(false),loadProtection(),loadAllowed()]);
  const covered=protection?people.filter(p=>protection.get(p.id)==='on').length:null;
  return '<div class="banner '+(attention?'attention':'')+'">'+icon(attention?'message-circle':'shield-check')+'<div><h2>'+(attention?attention+' item'+(attention===1?' needs':'s need')+' a conversation':people.length?'Your family space is up to date':'Let\u2019s start with someone you love')+'</h2><p>'+(attention?'See the suggested next steps below.':'No outstanding requests for your input.')+'</p></div></div>'+
    '<div class="stats"><div class="stat"><div class="stat-top">Threats stopped'+icon('shield-check')+'</div><strong id="stat-stopped">'+stopped+'</strong><small>all recorded activity</small></div><div class="stat"><div class="stat-top">Family members'+icon('users')+'</div><strong id="stat-people">'+people.length+'</strong><small>'+(covered===null?'in your family':covered?covered+' with scam-site protection':'no devices protected yet')+'</small></div><div class="stat"><div class="stat-top">Needs your input'+icon('message-circle')+'</div><strong id="stat-attention">'+attention+'</strong><small>open items</small></div></div>'+
    '<div class="dashboard-columns"><div><div class="section-head"><h2>What Proteva caught &amp; handled</h2></div>'+(active.rows.length?'<div class="feed">'+active.rows.map(item=>feedItem(item)).join('')+'</div>'+moreButton(active.more):empty('Nothing needs your attention','Scam websites stopped on a protected device will appear here.'))+'</div><aside><div class="section-head"><h2>Your family</h2><button class="icon-btn" data-action="add-member" aria-label="Add family member" title="Add family member">'+icon('plus')+'</button></div>'+(people.length?people.slice(0,5).map(p=>memberHtml(p,true)).join('')+'<button class="btn btn-quiet full" data-view="family">View family'+icon('arrow-right')+'</button>':memberEmpty())+'<section class="digest"><p class="eyebrow">The last 7 days</p><h3>'+week+' recorded stop'+(week===1?'':'s')+'</h3><p>Includes archived activity and any sample events you added.</p></section></aside></div>'+
    '<div class="demo-actions"><p>Get a feel for a calmer kind of protection.</p><button class="btn btn-quiet" data-action="simulate">'+icon('flask-conical')+'Explore a sample event</button></div>';
}
async function familyHtml() {
  const [people] = await Promise.all([members(),memberCounts(),loadProtection()]);
  return people.length ? people.map(p=>memberHtml(p)).join('') : memberEmpty();
}
async function personHtml() {
  const id = state.person, epoch=state.epoch;
  const [people, active, history, checks, devices] = await Promise.all([members(),activity(false,id),activity(true,id),scamChecks(id),devicesFor(id),loadAllowed()]);
  if (epoch!==state.epoch) return '';
  const person = people.find(p=>p.id===id);
  if (!person) return empty('This profile is no longer available', 'Return to Family to see your current profiles.');
  const meta = [person.relationship, person.devices || person.device, person.birth_year ? 'Born '+person.birth_year : null].filter(Boolean).join(' \u00b7 ');
  const activated = devices?.filter(device=>device.activated_at) || [];
  const protectedNow = activated.some(device=>!deviceQuiet(device));
  return '<header class="person-header"><span class="avatar">'+esc(initials(person.name))+'</span><div><h1 tabindex="-1">'+esc(person.name)+'</h1><p class="muted">'+esc(meta)+'</p>'+(protectedNow?'<span class="pill">'+icon('shield-check')+'Scam-site protection on</span>':activated.length?'<span class="pill attention">Not heard from lately</span>':devices?'<span class="pill neutral">No device set up</span>':'')+'</div><button class="btn btn-secondary" data-edit="'+esc(id)+'">'+icon('pencil')+'Edit details</button></header>'+
    (person.notes?'<p class="person-notes">'+esc(person.notes)+'</p>':'')+
    deviceSectionHtml(person,devices)+allowedHtml(person)+
    '<div class="section-head"><h2>Current activity</h2></div>'+(active.rows.length?'<div class="feed">'+active.rows.map(item=>feedItem(item)).join('')+'</div>':empty('No open items','Nothing needs your input for this person.'))+
    '<div class="section-head"><h2>History</h2><button class="btn btn-secondary" data-check-person="'+esc(id)+'">'+icon('scan-text')+'Check a message</button></div>'+combinedHistoryHtml(history.rows,checks)+moreButton(active.more||history.more);
}
// Devices paired for scam-site protection. A failed read (for example before the device
// tables exist) hides the section instead of claiming there are no devices.
async function devicesFor(personId) {
  try {
    const {data,error}=await sb.from('device_installations').select('id,label,created_at,activated_at,last_seen_at,setup_expires_at')
      .eq('person_id',personId).is('revoked_at',null).order('created_at');
    return error?null:data;
  } catch { return null; }
}
function deviceSectionHtml(person,devices) {
  if (!devices) return '';
  const now=Date.now();
  const rows=devices.map(device=>{
    const waiting=!device.activated_at, expired=waiting && !(Date.parse(device.setup_expires_at)>now);
    const status=!waiting&&deviceQuiet(device)?'Not heard from since '+dateLabel(device.last_seen_at || device.activated_at)+'. Check that protection is still on.'
      : !waiting?'Protected'+(device.last_seen_at?' \u00b7 last active '+dateLabel(device.last_seen_at):'')
      : expired?'Setup link expired. Set up again to send a new link.':'Waiting for setup \u00b7 link works until '+dateLabel(device.setup_expires_at,true);
    return '<li class="device"><span class="device-icon">'+icon(waiting||deviceQuiet(device)?'smartphone':'shield-check')+'</span><div><strong>'+esc(device.label)+'</strong><p class="muted">'+esc(status)+'</p></div>'+(waiting&&!expired&&setupLinks.has(device.id)?'<button class="btn btn-secondary" type="button" data-device-show="'+esc(device.id)+'">Show code</button>':'')+(waiting?'':'<button class="btn btn-quiet" type="button" data-device-rename="'+esc(device.id)+'" data-device-label="'+esc(device.label)+'" aria-label="Rename '+esc(device.label)+'">Rename</button>')+'<button class="btn btn-quiet" type="button" data-device-remove="'+esc(device.id)+'" data-device-label="'+esc(device.label)+'">Remove</button></li>';
  }).join('');
  return '<div class="section-head"><h2>Scam-site protection</h2><button class="btn btn-secondary" type="button" data-device-setup="'+esc(person.id)+'" data-person-name="'+esc(person.name)+'">'+icon('smartphone')+'Set up an iPhone</button></div>'+
    (rows?'<ul class="device-list">'+rows+'</ul>':'<p class="muted device-empty">Blocks known scam websites on '+esc(person.name)+'\u2019s iPhone or iPad. Only blocked scam sites are shared with you; normal browsing is never recorded.</p>');
}
async function deviceRequest(body) {
  const {data,error}=await sb.auth.getSession();
  if (error || !data.session) throw new Error('Please sign in again.');
  const response=await fetch('/api/device-pair',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+data.session.access_token},body:JSON.stringify(body)});
  const result=await response.json().catch(()=>({}));
  if (!response.ok) throw Object.assign(new Error(typeof result.error==='string'?result.error:'We couldn\u2019t update device protection. Please try again.'),{reason:result.reason});
  return result;
}
// Links made since signing in, so the setup window can be reopened. Never stored.
const setupLinks = new Map();
let setupTimer = null, setupLink = null, setupCodeShown = false, renaming = null;
const SETUP_STEPS = ['waiting','opened','downloaded','protected'];
const setupText = link => ({
  waiting:'Scan this with '+link.name+'\u2019s iPhone or iPad.',
  opened:'It\u2019s open on their phone. Next, download protection.',
  downloaded:'Downloaded. One part left: install it.',
  protected:'Protection is on. '+link.name+' is all set.',
  gone:'This code no longer works.'
});
// Shows only what the current step needs. The code can be brought back while it still works.
function renderSetup(step=$('device-dialog').dataset.step) {
  const at=SETUP_STEPS.indexOf(step), middle=step==='opened' || step==='downloaded';
  const showCode=step==='waiting' || (middle && setupCodeShown);
  if ($('device-dialog').dataset.step!==step) {
    $('device-dialog').dataset.step=step; $('device-status').textContent=setupText(setupLink)[step]; message('device-message');
  }
  $('device-track').hidden=at<0;
  [...$('device-track').children].forEach((item,index)=>{
    const done=index<at || step==='protected';
    item.classList.toggle('done',done);
    if (index===at && !done) item.setAttribute('aria-current','step'); else item.removeAttribute('aria-current');
  });
  $('device-share').hidden=!showCode;
  $('device-do-opened').hidden=showCode || step!=='opened';
  $('device-do-downloaded').hidden=showCode || step!=='downloaded';
  $('device-code-again').hidden=showCode || !middle;
  $('device-finish').hidden=step!=='protected';
  $('device-expired').hidden=step!=='gone';
  $('device-help').hidden=step==='protected' || step==='gone';
  const minutes=Math.max(1,Math.ceil((Date.parse(setupLink.expiresAt)-Date.now())/60000));
  $('device-expiry').textContent=Number.isFinite(minutes)?'Works for '+(minutes===1?'1 more minute':minutes+' more minutes')+', for one device.':'';
}
function showSetupWay(way) {
  $('device-together').hidden=way!=='together'; $('device-apart').hidden=way!=='apart';
  document.querySelector('[name="device-way"][value="'+way+'"]').checked=true;
}
async function drawQr(url) {
  const box=$('device-qr'); box.replaceChildren();
  try {
    const {default:qrcode}=await import('/vendor/qrcode.esm.js');
    if ($('device-link').value!==url) return;
    const qr=qrcode(0,'M'); qr.addData(url); qr.make();
    const size=qr.getModuleCount(); let path='';
    for (let y=0;y<size;y++) for (let x=0;x<size;x++) if (qr.isDark(y,x)) path+='M'+(x+4)+' '+(y+4)+'h1v1h-1z';
    box.innerHTML='<svg viewBox="0 0 '+(size+8)+' '+(size+8)+'" shape-rendering="crispEdges" aria-hidden="true"><path d="'+path+'"/></svg>';
  } catch { if ($('device-link').value===url) showSetupWay('apart'); /* The link works without the code. */ }
}
function stopSetupWatch() { clearInterval(setupTimer); setupTimer=null; }
// Follows one setup link while its window is open. Failed checks are simply tried again.
function watchSetup(link) {
  stopSetupWatch();
  const code=link.url.split('#')[1], epoch=state.epoch; let checking=false;
  const check=async()=>{
    if (document.hidden || checking) return;
    checking=true;
    try {
      const response=await fetch('/api/device-status',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code}),signal:AbortSignal.timeout(8000)});
      const step=response.ok?(await response.json()).state:null;
      if (setupTimer!==timer || epoch!==state.epoch) return;
      const known=step==='gone' || SETUP_STEPS.includes(step);
      if (known && step!==$('device-dialog').dataset.step) setupCodeShown=false;
      renderSetup(known?step:undefined);
      if (step==='protected' || step==='gone') { stopSetupWatch(); if (state.view==='person') await loadView(); }
    } catch { /* Try again on the next check. */ } finally { checking=false; }
  };
  const timer=setInterval(check,3000);
  setupTimer=timer; check();
}
function openSetup(link) {
  setupLink=link; setupCodeShown=false;
  $('device-title').textContent='Protect '+link.name+'\u2019s device';
  $('device-link').value=link.url; $('device-finish-form').reset(); $('device-help').open=false; message('device-message');
  $('share-device-link').hidden=typeof navigator.share!=='function';
  delete $('device-dialog').dataset.step; renderSetup('waiting'); showSetupWay('together');
  drawQr(link.url);
  if (!$('device-dialog').open) showDialog('device-dialog');
  watchSetup(link);
}
async function startDeviceSetup(button,{personId,name}) {
  const epoch=state.epoch;
  button.disabled=true;
  try {
    const result=await deviceRequest({action:'create',personId});
    if (epoch!==state.epoch) return;
    const link={id:result.installationId,url:result.setupUrl,expiresAt:result.expiresAt,personId,name};
    if (link.id) setupLinks.set(link.id,link);
    openSetup(link);
    await loadView();
  } catch (error) {
    if (epoch!==state.epoch) return;
    if (error.reason==='plan') { $('device-dialog').close(); toast(error.message); await openUpgrade(); }
    else if ($('device-dialog').open) message('device-message',error.message);
    else toast(error.message);
  } finally { button.disabled=false; }
}
function openRename(button) {
  renaming=button.dataset.deviceRename;
  $('device-name-input').value=button.dataset.deviceLabel; message('device-name-message');
  showDialog('device-name-dialog'); $('device-name-input').select();
}
async function saveDeviceName(installationId,value,messageId) {
  const epoch=state.epoch, label=value.trim();
  message(messageId);
  if (!installationId || !label) { message(messageId,'Enter a name for this device.'); return false; }
  try {
    await deviceRequest({action:'rename',installationId,label});
    if (epoch!==state.epoch) return false;
    await loadView();
    return epoch===state.epoch;
  } catch (error) { if (epoch===state.epoch) message(messageId,error.message); return false; }
}
async function removeDevice(button) {
  const epoch=state.epoch;
  if (!confirm('Remove '+button.dataset.deviceLabel+'? Proteva will stop blocking scam sites on it. To finish, remove \u201cProteva Protection\u201d in the iPhone\u2019s Settings \u203a General \u203a VPN & Device Management.')) return;
  button.disabled=true;
  try {
    await deviceRequest({action:'remove',installationId:button.dataset.deviceRemove});
    if (epoch!==state.epoch) return;
    toast('Device removed. Remember to remove the profile from the iPhone too.');
    await loadView();
  } catch (error) { if (epoch===state.epoch) { toast(error.message); button.disabled=false; } }
}
async function copyDeviceLink() {
  try { await navigator.clipboard.writeText($('device-link').value); message('device-message','Link copied.','success'); }
  catch { $('device-link').select(); message('device-message','Select the link above and copy it.'); }
}
async function shareDeviceLink() {
  try { await navigator.share({title:'Proteva protection',text:'Here\u2019s the link to turn on Proteva scam-site protection. Please open it in Safari on your iPhone:',url:$('device-link').value}); }
  catch (error) { if (error.name!=='AbortError') message('device-message','Sharing was unavailable. You can copy the link instead.'); }
}
async function profileHtml() {
  const people = await members();
  return '<section class="settings-section"><div><span class="avatar">'+esc(initials(state.user.email))+'</span><h2>Caregiver account</h2></div><dl><div class="kv"><dt>Email</dt><dd>'+esc(state.user.email)+'</dd></div><div class="kv"><dt>Family members</dt><dd>'+people.length+'</dd></div><div class="kv"><dt>Member since</dt><dd>'+esc(dateLabel(state.user.created_at))+'</dd></div></dl></section>';
}
async function loadView() {
  if (!state.user) return;
  const view = state.view, request = ++state.request, epoch = state.epoch;
  const target = $(containers[view]);
  if (!target) return;
  target.innerHTML = loading();
  try {
    let html;
    if (view==='dashboard') html = await dashboardHtml();
    if (view==='family') html = await familyHtml();
    if (view==='person') html = await personHtml();
    if (view==='profile') html = await profileHtml();
    if (view==='history') {
      const [, records, checks] = await Promise.all([members(),activity(true),scamChecks(),loadAllowed()]);
      if (request!==state.request || epoch!==state.epoch) return;
      html=combinedHistoryHtml(records.rows, checks)+moreButton(records.more);
    }
    if (request!==state.request || epoch!==state.epoch) return;
    target.innerHTML = html;
  } catch (error) {
    if (request!==state.request || epoch!==state.epoch) return;
    target.innerHTML = empty('We couldn\u2019t load this right now',errorText(error,'Your saved data is unchanged. Check your connection and try again.'),'<button class="btn btn-secondary" data-action="retry">'+icon('refresh-cw')+'Try again</button>');
  }
  icons();
}
async function navigate(view, {focus = true, reset = true} = {}) {
  if (!views.includes(view) || !state.user) return;
  state.view = view;
  if (reset) state.limit = 20;
  for (const name of views) $('view-'+name).hidden = name!==view;
  document.querySelectorAll('.nav-item').forEach(button=>{
    if (button.dataset.view===(view==='person'?'family':view)) button.setAttribute('aria-current','page');
    else button.removeAttribute('aria-current');
  });
  $('breadcrumb').textContent='Your family / '+labels[view];
  document.title=labels[view]+' | Proteva';
  closeMenu(); setMobile(false);
  if (focus) document.querySelector('#view-'+view+' h1')?.focus();
  if (view==='checker') await loadCheckerPeople();
  else if (view==='settings') await loadAlertSettings();
  else await loadView();
}
// Scam alert emails: right away (the default when nothing is saved), daily, or off.
async function loadAlertSettings() {
  const epoch=state.epoch, box=$('alert-settings');
  box.disabled=true; message('alert-message');
  try {
    const {data,error}=await sb.from('alert_settings').select('block_alerts,weekly_report').eq('user_id',state.user.id).maybeSingle();
    if (error) throw error;
    if (epoch!==state.epoch) return;
    box.dataset.saved=data?.block_alerts || 'instant';
    const choice=box.querySelector('input[value="'+box.dataset.saved+'"]');
    if (choice) choice.checked=true;
    $('weekly-report').checked=data?.weekly_report!==false;
    box.disabled=false;
  } catch {
    if (epoch===state.epoch) message('alert-message','We couldn\u2019t load your alert setting. Please try again in a moment.');
  }
}
async function saveWeeklyReport(input) {
  const box=$('alert-settings'), wanted=input.checked;
  box.disabled=true; message('alert-message');
  try {
    const {error}=await sb.from('alert_settings').upsert({user_id:state.user.id,weekly_report:wanted,updated_at:new Date().toISOString()},{onConflict:'user_id'});
    if (error) throw error;
    message('alert-message',wanted?'Saved. Your weekly report comes on Mondays while a loved one has a protected device.':'Saved. You won\u2019t get the weekly report.','success');
  } catch {
    input.checked=!wanted;
    message('alert-message','We couldn\u2019t save that just now. Please try again.');
  } finally { box.disabled=false; }
}
async function saveAlertSetting(input) {
  const box=$('alert-settings'), previous=box.dataset.saved;
  box.disabled=true; message('alert-message');
  try {
    const {error}=await sb.from('alert_settings').upsert({user_id:state.user.id,block_alerts:input.value,updated_at:new Date().toISOString()},{onConflict:'user_id'});
    if (error) throw error;
    box.dataset.saved=input.value;
    message('alert-message',input.value==='instant'?'Saved. We\u2019ll email '+state.user.email+' when a scam website is blocked.':input.value==='daily'?'Saved. You\u2019ll get one summary email each morning when something was blocked.':'Saved. Blocks will only show in your activity.','success');
  } catch {
    const back=box.querySelector('input[value="'+(previous || 'instant')+'"]');
    if (back) back.checked=true;
    message('alert-message','We couldn\u2019t save that just now. Please try again.');
  } finally { box.disabled=false; }
}
async function loadCheckerPeople() {
  const epoch=state.epoch, request=++checkerPeopleRequest, select=$('checker-person');
  const selected=suggestedPerson || select.value;
  suggestedPerson='';
  select.disabled=true; checkerPeopleLoading=true;
  message('checker-person-message');
  try {
    const people=await members();
    if (epoch!==state.epoch || request!==checkerPeopleRequest) return;
    select.replaceChildren(new Option('Just checking / not linked',''),...people.map(p=>new Option(p.name,p.id)));
    select.value=people.some(p=>p.id===selected)?selected:'';
    message('checker-person-message');
  } catch {
    if (epoch===state.epoch && request===checkerPeopleRequest) {
      select.replaceChildren(new Option('Just checking / not linked',''));
      message('checker-person-message','Family members could not be loaded. This check will not be linked.','error');
    }
  } finally {
    if (epoch===state.epoch && request===checkerPeopleRequest) {
      checkerPeopleLoading=false;
      if ($('checker-form').getAttribute('aria-busy')==='true') select.dataset.wasDisabled='false';
      else select.disabled=false;
    }
  }
}
function openConversation(id) {
  const check=checkRecords.get(id);
  if (!check) return;
  const person=state.members.find(p=>p.id===check.person_id);
  $('conversation-draft').value=conversationDraft(check,person?.name);
  message('conversation-message');
  $('share-conversation').hidden=typeof navigator.share!=='function';
  showDialog('conversation-dialog');
}
async function copyConversation() {
  const epoch=state.epoch;
  try {
    await navigator.clipboard.writeText($('conversation-draft').value);
    if (epoch===state.epoch) message('conversation-message','Message copied.','success');
  } catch {
    if (epoch===state.epoch) {
      $('conversation-draft').focus(); $('conversation-draft').select();
      message('conversation-message','Copy was unavailable. Your draft is selected so you can copy it yourself.');
    }
  }
}
async function shareConversation() {
  const epoch=state.epoch;
  try { await navigator.share({text:$('conversation-draft').value}); }
  catch (error) { if (epoch===state.epoch && error.name!=='AbortError') message('conversation-message','Sharing was unavailable. You can copy your message instead.'); }
}
async function setFollowup(input) {
  const id=input.dataset.followup, check=checkRecords.get(id), epoch=state.epoch;
  if (!check || check.saved===false || pending.has('followup:'+id)) return;
  const completed=input.checked;
  pending.add('followup:'+id);
  const inputs=()=>[...document.querySelectorAll('[data-followup]')].filter(el=>el.dataset.followup===id);
  for (const el of inputs()) el.disabled=true;
  try {
    const {data}=await result(sb.rpc('set_check_followup',{check_id:id,completed}).abortSignal(AbortSignal.timeout(10000)));
    if (epoch!==state.epoch) return;
    const updated=data?.find(row=>row.id===id);
    if (!updated || (completed ? !Number.isFinite(Date.parse(updated.followed_up_at)) : updated.followed_up_at!==null)) throw new Error('Follow-up was not saved');
    check.followed_up_at=updated.followed_up_at;
    checkRecords.set(id,check);
    for (const controls of document.querySelectorAll('[data-check-controls]')) {
      if (controls.dataset.checkControls===id) controls.querySelector('.followup-date').textContent=check.followed_up_at?'Followed up '+dateLabel(check.followed_up_at)+'. Assessment unchanged.':'';
    }
    toast(completed?'Follow-up recorded. The assessment has not changed.':'Follow-up undone. The assessment has not changed.');
  } catch {
    if (epoch===state.epoch) toast('We could not save your follow-up. Please try again.');
  } finally {
    pending.delete('followup:'+id);
    if (epoch===state.epoch) for (const el of inputs()) { el.checked=!!check.followed_up_at; el.disabled=false; }
  }
}
function closeMenu() { $('account-menu').hidden=true; $('account-btn').setAttribute('aria-expanded','false'); }
function setMobile(open) {
  $('sidebar').classList.toggle('open',open);
  $('mobile-menu').setAttribute('aria-expanded',String(open));
  $('sidebar').inert=matchMedia('(max-width:800px)').matches&&!open;
}
function showDialog(id) { $(id).showModal(); icons(); }
// Daily scam-check allowance in the sidebar. A failed read hides the card; it never blocks the app.
let usageRequest=0;
async function loadUsage() {
  const epoch=state.epoch, request=++usageRequest;
  try {
    const {data,error}=await sb.rpc('get_scam_check_usage');
    if (epoch!==state.epoch || request!==usageRequest) return;
    const row=Array.isArray(data)?data[0]:data;
    if (error || !row || !Number.isInteger(row.daily_limit) || !Number.isInteger(row.used_today)) throw new Error('Usage unavailable');
    renderUsage(row);
  } catch { if (epoch===state.epoch && request===usageRequest) $('usage-card').hidden=true; }
}
function renderUsage(row) {
  const limit=Math.max(0,row.daily_limit), used=Math.min(Math.max(0,row.used_today),limit), left=limit-used;
  state.plan=row.plan;
  $('usage-plan').textContent=(row.plan_name || 'Free')+' plan';
  // Unlimited plans have a quiet fair-use ceiling; show the count, not a countdown.
  $('usage-count').textContent=row.unlimited===true&&left>0?'Unlimited · '+used+' used':left>0?left+' of '+limit+' left':'All '+limit+' used';
  $('usage-meter').setAttribute('aria-valuemax',String(limit));
  $('usage-meter').setAttribute('aria-valuenow',String(used));
  $('usage-meter').setAttribute('aria-valuetext',row.unlimited===true&&left>0?used+' checks used today':used+' of '+limit+' checks used today');
  $('usage-fill').style.width=(limit?Math.round(used/limit*100):100)+'%';
  $('usage-card').classList.toggle('used-up',left===0);
  const resets=new Date(row.resets_at);
  $('usage-reset').textContent=Number.isFinite(resets.getTime())?'Resets at '+dateLabel(resets,true):'Resets daily';
  $('usage-card').hidden=false;
}
// Free address checks returned by the server. Only fixed labels are shown; domains are escaped.
function linkReport(links) {
  if (!Array.isArray(links)) return '';
  const valid=links.filter(link=>link && typeof link.domain==='string' && link.domain.length<=253 && ['high','medium','low'].includes(link.risk) && Array.isArray(link.signals) && link.signals.every(id=>Object.hasOwn(SIGNALS,id))).slice(0,10);
  if (!valid.length) return '';
  const items=valid.map(link=>{
    const flagged=link.signals.length>0;
    const pill=link.risk==='high'?'<span class="pill warn">Warning signs</span>':link.risk==='medium'?'<span class="pill attention">Be careful</span>':'<span class="pill neutral">No address warnings</span>';
    const real=typeof link.impersonates==='string' && /^[a-z0-9.-]{3,253}$/.test(link.impersonates)?'<p class="link-real">This is not <strong>'+esc(link.impersonates)+'</strong>.</p>':'';
    const reasons=flagged?'<ul>'+link.signals.map(id=>'<li>'+esc(SIGNALS[id].label)+'</li>').join('')+'</ul>':'';
    return '<li class="link-item '+link.risk+'"><div class="link-head"><strong class="link-domain">'+esc(link.domain)+'</strong>'+pill+'</div>'+real+reasons+'</li>';
  }).join('');
  return '<section class="result-section link-report"><h3>Links in this message</h3><ul class="link-list">'+items+'</ul><p class="help-text">This checks the address only. It cannot confirm a website is safe. To visit a company, type its address yourself or use its app.</p></section>';
}
// Instant, free link preview while typing. The parser loads only when needed;
// if it cannot load, the preview simply stays hidden and the checker works as before.
let linkChecker=null, linkPreviewTimer=0, linkPreviewRevision=0;
function loadLinkChecker() {
  linkChecker??=Promise.all([import('/vendor/tldts.esm.min.js'),import('./links-core.js')])
    .then(([tldts,core])=>core.createLinkChecker(tldts.parse))
    .catch(()=>{ linkChecker=null; return null; });
  return linkChecker;
}
function clearLinkPreview() { linkPreviewRevision++; clearTimeout(linkPreviewTimer); $('checker-link-preview').hidden=true; $('checker-link-preview').replaceChildren(); }
function scheduleLinkPreview() {
  clearTimeout(linkPreviewTimer);
  const revision=++linkPreviewRevision, text=$('checker-input').value;
  if (!/[a-z0-9-]\.[a-z]{2,}/i.test(text)) { $('checker-link-preview').hidden=true; $('checker-link-preview').replaceChildren(); return; }
  linkPreviewTimer=setTimeout(async()=>{
    const checker=await loadLinkChecker();
    if (revision!==linkPreviewRevision) return;
    const flagged=checker?checker.checkLinks(text).filter(link=>link.signals.length && link.risk!=='low'):[];
    if (!flagged.length) { $('checker-link-preview').hidden=true; $('checker-link-preview').replaceChildren(); return; }
    $('checker-link-preview').innerHTML='<p class="link-preview-title">'+icon('triangle-alert')+'Before you check: '+(flagged.length===1?'this link has':'these links have')+' warning signs. Don\u2019t open '+(flagged.length===1?'it':'them')+'.</p>'+linkReport(flagged);
    $('checker-link-preview').hidden=false; icons();
  },350);
}
function priceLabel(cents) { return Number.isInteger(cents)?'$'+(cents/100).toFixed(cents%100?2:0)+' / month':'Free'; }
async function openUpgrade() {
  const epoch=state.epoch;
  message('upgrade-message');
  $('upgrade-plans').innerHTML=loading();
  showDialog('upgrade-dialog');
  try {
    const [plans,interest]=await Promise.all([
      result(sb.from('scam_check_plans').select('*').order('sort_order')),
      result(sb.from('plan_interest').select('plan').eq('user_id',state.user.id))
    ]);
    if (epoch!==state.epoch) return;
    const asked=new Set((interest.data || []).map(row=>row.plan));
    $('upgrade-plans').innerHTML=(plans.data || []).map(plan=>{
      const current=plan.plan===(state.plan || 'free');
      const action=current?'<span class="pill">Your plan</span>'
        : plan.plan==='free'?''
        : asked.has(plan.plan)?'<span class="pill neutral">'+icon('check')+'We&rsquo;ll let you know</span>'
        : '<button class="btn btn-primary" type="button" data-notify-plan="'+esc(plan.plan)+'">Notify me</button>';
      const members=(Number.isInteger(plan.family_members)?' &middot; '+(plan.family_members===1?'protects 1 loved one':'protects up to '+plan.family_members+' loved ones'):'')
        +(Number.isInteger(plan.devices_per_person)&&plan.devices_per_person>0?' &middot; '+plan.devices_per_person+' protected devices each':'');
      const checks=plan.unlimited===true?'Unlimited scam checks':esc(plan.daily_checks)+' scam checks a day';
      return '<article class="upgrade-plan'+(current?' current':'')+'"><div><h3>'+esc(plan.display_name)+(Number.isInteger(plan.monthly_price_cents)?' <span>'+esc(priceLabel(plan.monthly_price_cents))+'</span>':'')+'</h3><p><strong>'+checks+'</strong>'+members+'</p></div>'+action+'</article>';
    }).join('') || empty('Plans are not available right now','Please try again in a moment.');
    icons();
  } catch {
    if (epoch===state.epoch) { $('upgrade-plans').replaceChildren(); message('upgrade-message','We couldn’t load the plans. Please try again in a moment.'); }
  }
}
async function notifyPlan(button) {
  const plan=button.dataset.notifyPlan;
  button.disabled=true; message('upgrade-message');
  try {
    const {error}=await sb.from('plan_interest').insert({plan});
    if (error && error.code!=='23505') throw error;
    const done=document.createElement('span');
    done.className='pill neutral'; done.innerHTML=icon('check')+'We&rsquo;ll let you know';
    button.replaceWith(done); icons();
    message('upgrade-message','Thanks! We’ll email '+(state.user?.email || 'you')+' when this plan opens. Nothing has been charged.','success');
  } catch {
    button.disabled=false;
    message('upgrade-message','We couldn’t save that just now. Please try again.');
  }
}
function closeDialog(id) {
  if ($(id).getAttribute('aria-busy')==='true' || $(id).querySelector('[aria-busy="true"]')) return;
  $(id).close();
}
function clearSession() {
  state.epoch++; state.request++; state.user=null; state.members=[]; state.person=null; state.editing=null; state.deleting=null; state.consent=false;
  checkerController?.abort();
  checkerPeopleRequest++; checkerPeopleLoading=false; suggestedPerson=''; checkRecords.clear();
  $('checker-person').replaceChildren(new Option('Just checking / not linked',''));
  $('conversation-draft').value=''; message('conversation-message');
  busy($('checker-form'),false); $('checker-thinking').hidden=true;
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
  for (const id of Object.values(containers)) $(id).replaceChildren();
  $('checker-result').replaceChildren(); $('checker-input').value=''; $('checker-count').textContent='0 / 4,000 characters'; clearCheckerImage(); clearLinkPreview();
  for (const id of ['auth-form','member-form','password-form','account-delete-form']) $(id).reset();
  for (const id of ['account-email','settings-email','user-initial']) $(id).textContent='';
  $('onboarding-content').replaceChildren(); $('delete-description').textContent='';
  usageRequest++; state.plan=null; $('usage-card').hidden=true; $('upgrade-plans').replaceChildren(); message('upgrade-message');
  onboardDraft={name:'',relationship:'',devices:''}; activeCounts={}; protection=null;
  setupLinks.clear(); stopSetupWatch(); setupLink=null; renaming=null; allowedSites=[]; allowing=null; $('device-link').value=''; $('device-qr').replaceChildren();
  $('app-shell').hidden=true; $('auth-screen').hidden=false;
  closeMenu(); setMobile(false); message('auth-message');
}
async function enterApp(user, recovery = false) {
  if (state.user?.id===user.id && !recovery) return;
  if (state.user) clearSession();
  state.user=user; const epoch=++state.epoch;
  $('auth-screen').hidden=true; $('app-shell').hidden=false;
  $('account-email').textContent=user.email || 'Your account';
  $('settings-email').textContent=user.email || '';
  $('user-initial').textContent=initials(user.email);
  $('password').value='';
  const usage=loadUsage();
  await navigate(recovery?'settings':'dashboard',{focus:false});
  if (epoch!==state.epoch) return;
  if (recovery) { message('password-message','Choose your new password below.','success'); $('new-password').focus(); return; }
  // Arriving from an "Upgrade to ..." button on the homepage opens the plan list.
  const params=new URLSearchParams(location.search), wanted=params.get('plans');
  if (params.has('plans')) {
    history.replaceState(null,'',location.pathname+location.hash);
    await usage;
    if (epoch!==state.epoch) return;
    await openUpgrade();
    if (epoch===state.epoch && wanted) document.querySelector('[data-notify-plan="'+CSS.escape(wanted)+'"]')?.focus();
    return;
  }
  try {
    const {count} = await result(sb.from('protected_people').select('id',{count:'exact',head:true}).eq('user_id',user.id));
    let done=false; try { done=localStorage.getItem('proteva_onboarded:'+user.id)==='1'; } catch { /* Optional local preference. */ }
    if (!done && count===0 && epoch===state.epoch) startOnboarding();
  } catch { /* A failed read must never be treated as an empty account. */ }
}
async function handleAuth(event) {
  event.preventDefault();
  const form=event.currentTarget;
  if (form.getAttribute('aria-busy')==='true') return;
  message('auth-message');
  if (!sb) return message('auth-message','Proteva could not start. Please refresh this page.');
  busy(form,true);
  const signup=state.signup;
  $('auth-btn').textContent=signup?'Creating account...':'Signing in...';
  try {
    const credentials={email:$('email').value.trim(),password:$('password').value};
    const {data,error}=await (signup?sb.auth.signUp(credentials):sb.auth.signInWithPassword(credentials));
    if (error) throw error;
    if (data.session) await enterApp(data.session.user);
    else { setAuthMode(false); message('auth-message','Check your email for a confirmation link, then come back to sign in.','success'); }
  } catch {
    message('auth-message',signup?'We couldn\u2019t create your account. Please check your details or try signing in.':'We couldn\u2019t sign you in. Check your email and password, or try again in a moment.');
  } finally { busy(form,false); $('auth-btn').textContent=state.signup?'Create account':'Sign in'; }
}
function setAuthMode(signup) {
  state.signup=signup; message('auth-message');
  $('auth-title').textContent=signup?'A little more peace of mind':'Welcome back';
  $('auth-subtitle').textContent=signup?'Create your caregiver account. Set up together.':'A little peace of mind, all in one place.';
  $('auth-btn').textContent=signup?'Create account':'Sign in';
  $('auth-toggle-label').textContent=signup?'Already have an account?':'New to Proteva?';
  $('auth-toggle').textContent=signup?'Sign in':'Create an account';
  $('forgot-password').hidden=signup;
  $('password').autocomplete=signup?'new-password':'current-password';
  $('password').minLength=signup?8:6;
}

async function logout() {
  if (pending.has('logout')) return;
  pending.add('logout');
  try {
    const {error}=await sb.auth.signOut({scope:'local'});
    if (error) throw error;
    clearSession(); setAuthMode(false);
    message('auth-message','You have been signed out.','success');
  } catch { toast('We couldn\u2019t sign out. Please try again.'); }
  finally { pending.delete('logout'); }
}
async function forgotPassword() {
  const email=$('email');
  if (!email.reportValidity()) return;
  if (pending.has('reset')) return;
  pending.add('reset'); $('forgot-password').disabled=true;
  try {
    const {error}=await sb.auth.resetPasswordForEmail(email.value.trim(),{redirectTo:location.origin+'/app.html'});
    if (error) throw error;
    message('auth-message','If an account exists for this email, you\u2019ll receive a password reset link.','success');
  } catch { message('auth-message','We couldn\u2019t send a reset email. Please try again later.'); }
  finally { pending.delete('reset'); $('forgot-password').disabled=false; }
}
async function changePassword(event) {
  event.preventDefault();
  const form=event.currentTarget, epoch=state.epoch;
  if (form.getAttribute('aria-busy')==='true') return;
  message('password-message');
  if ($('new-password').value!==$('confirm-password').value) return message('password-message','The passwords don\u2019t match. Please check them and try again.');
  busy(form,true);
  try {
    const {error}=await sb.auth.updateUser({password:$('new-password').value});
    if (error) throw error;
    if (epoch===state.epoch) { form.reset(); message('password-message','Your password has been updated.','success'); }
  } catch { if (epoch===state.epoch) message('password-message','We couldn\u2019t update your password. Try again, or request a new reset link from sign-in.'); }
  finally { busy(form,false); }
}
async function deleteAccount(event) {
  event.preventDefault();
  const form=event.currentTarget, epoch=state.epoch, userId=state.user?.id;
  if (!userId || form.getAttribute('aria-busy')==='true') return;
  message('account-delete-message'); busy(form,true);
  $('account-delete-btn').textContent='Deleting...';
  try {
    const {data,error}=await sb.auth.getSession();
    if (error || !data.session) throw new Error('Please sign in again.');
    const response=await fetch('/api/account-delete',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+data.session.access_token},body:JSON.stringify({password:$('account-delete-password').value})});
    const body=await response.json().catch(()=>({}));
    if (!response.ok || body.deleted!==true) throw new Error(typeof body.error==='string'?body.error:'We couldn\u2019t delete your account just now. Please try again in a moment.');
    try { localStorage.removeItem('proteva_onboarded:'+userId); } catch { /* Optional local preference. */ }
    // The account is gone, so a failed sign-out request doesn't matter; this clears the browser's copy.
    await sb.auth.signOut({scope:'local'}).catch(()=>{});
    await new Promise(resolve=>setTimeout(resolve)); // let the SIGNED_OUT handler finish first
    clearSession(); setAuthMode(false);
    message('auth-message','Your account and everything in it have been deleted.','success');
  } catch (error) {
    if (epoch===state.epoch) message('account-delete-message',error instanceof TypeError?'We couldn\u2019t reach Proteva. Check your connection and try again.':error.message);
  } finally { busy(form,false); $('account-delete-btn').textContent='Delete account'; }
}
function openMember(id = null) {
  const person=id?state.members.find(p=>p.id===id):null;
  if (id && !person) return;
  state.editing=id; $('member-form').reset(); message('member-message');
  $('member-title').textContent=id?'Edit family member':'Add a family member';
  $('save-member-btn').textContent=id?'Save changes':'Add family member';
  $('member-name').value=person?.name || '';
  const relationship=person?.relationship || '';
  const predefined=Array.from($('member-relationship').options).some(o=>o.value===relationship);
  $('member-relationship').value=predefined?relationship:'Other';
  $('member-other').value=predefined?'':relationship;
  updateRelationship();
  $('member-devices').value=person?.devices || person?.device || '';
  $('member-birthyear').value=person?.birth_year || '';
  $('member-protection').value=person?.protection_level || 'standard';
  $('member-notes').value=person?.notes || '';
  showDialog('member-dialog');
}
function updateRelationship() {
  const other=$('member-relationship').value==='Other';
  $('relationship-other-field').hidden=!other;
  $('member-other').required=other;
}
async function saveMember(event) {
  event.preventDefault();
  const form=event.currentTarget, id=state.editing, epoch=state.epoch;
  if (form.getAttribute('aria-busy')==='true') return;
  message('member-message');
  const name=$('member-name').value.trim();
  if (!name) return message('member-message','Please enter their name.');
  const raw=$('member-birthyear').value, birthYear=raw?Number(raw):null;
  if (birthYear!==null && (!Number.isInteger(birthYear)||birthYear<1900||birthYear>new Date().getFullYear())) return message('member-message','Please enter a whole birth year between 1900 and this year.');
  const relationship=$('member-relationship').value==='Other'?$('member-other').value.trim():$('member-relationship').value;
  if ($('member-relationship').value==='Other'&&!relationship) return message('member-message','Please describe your relationship.');
  const payload={name,relationship:relationship||null,devices:$('member-devices').value.trim()||null,birth_year:birthYear,protection_level:$('member-protection').value,notes:$('member-notes').value.trim()||null};
  busy(form,true);
  try {
    const query=id?sb.from('protected_people').update(payload).eq('id',id).eq('user_id',state.user.id):sb.from('protected_people').insert({...payload,user_id:state.user.id});
    const {data}=await result(query.select('id'));
    if (!data?.length) throw new Error('No row saved');
    if (epoch!==state.epoch) return;
    $('member-dialog').close(); toast(id?'Family details updated.':'Family member added. Open their page to set up a device.');
    await loadView();
  } catch(error) { if (epoch===state.epoch) message('member-message',errorText(error,'We couldn\u2019t save those details. Your changes are still here; please try again.')); }
  finally { busy(form,false); }
}
function confirmDelete(id) {
  const person=state.members.find(p=>p.id===id);
  if (!person) return;
  state.deleting=id;
  $('delete-description').textContent='Remove '+person.name+' and all of their recorded activity? This cannot be undone. If their iPhone is protected, Proteva stops blocking scam sites on it. It does not uninstall anything from their device.';
  message('delete-message'); showDialog('delete-dialog');
}
async function deleteMember() {
  const id=state.deleting, epoch=state.epoch;
  if (!id || pending.has('delete')) return;
  pending.add('delete'); busy($('delete-dialog'),true);
  try {
    const {data}=await result(sb.from('protected_people').delete().eq('id',id).eq('user_id',state.user.id).select('id'));
    if (!data?.length) throw new Error('No row removed');
    if (epoch!==state.epoch) return;
    $('delete-dialog').close(); toast('Family member and their activity removed.');
    if (state.view==='person'&&state.person===id) await navigate('family'); else await loadView();
  } catch { if (epoch===state.epoch) message('delete-message','We couldn\u2019t remove this person. Please try again.'); }
  finally { pending.delete('delete'); busy($('delete-dialog'),false); }
}
async function archive(id, button) {
  if (pending.has(id)) return;
  const epoch=state.epoch;
  pending.add(id); button.disabled=true;
  try {
    const {data}=await result(sb.from('activity').update({resolved:true}).eq('id',id).eq('user_id',state.user.id).select('id'));
    if (!data?.length) throw new Error('No row archived');
    if (epoch!==state.epoch) return;
    toast('Moved to History. The recorded assessment is unchanged.');
    await loadView();
  } catch { if (epoch===state.epoch) toast('We couldn\u2019t archive that item. It is still in your activity.'); }
  finally { pending.delete(id); button.disabled=false; }
}
async function openSimulation() {
  const epoch=state.epoch;
  try {
    await members();
    if (epoch!==state.epoch) return;
    if (!state.members.length) { await navigate('family'); openMember(); return; }
    $('simulation-person').innerHTML=state.members.map(person=>'<option value="'+esc(person.id)+'">'+esc(person.name)+'</option>').join('');
    message('simulation-message'); showDialog('simulation-dialog');
  } catch { toast('We couldn\u2019t load your family. Please try again.'); }
}
const samples=[
  {icon:'shield-check',text:'Sample: blocked a fake support pop-up',tag:'stopped',detail_why:'A fake support message tried to persuade someone to call an unfamiliar number.',detail_did:'In this sample, Proteva would block the page and prevent the pop-up from reopening.',detail_actions:'No action is needed for this demonstration. Real support teams do not ask for payment through alarming pop-ups.'},
  {icon:'shield-check',text:'Sample: stopped a suspicious banking link',tag:'stopped',detail_why:'A message used urgency to direct someone to a look-alike banking website.',detail_did:'In this sample, Proteva would stop the unsafe page from opening.',detail_actions:'Open the bank app yourself or call the number on the bank card. Do not use contact details from the message.'},
  {icon:'message-circle',text:'Sample: an unfamiliar app needs a conversation',tag:'attention',detail_why:'An unfamiliar app requested permissions that did not match its purpose.',detail_did:'In this sample, Proteva would pause the app and explain the concern.',detail_actions:'Call your loved one and ask what they were trying to do. Help them find a trusted way to do it; you do not need to assess the app yourself.'}
];
async function simulate(event) {
  event.preventDefault();
  const form=event.currentTarget, epoch=state.epoch;
  if (form.getAttribute('aria-busy')==='true') return;
  const id=$('simulation-person').value;
  if (!state.members.some(p=>p.id===id)) return;
  busy(form,true); message('simulation-message');
  try {
    await result(sb.from('activity').insert({...samples[Math.floor(Math.random()*samples.length)],person_id:id,user_id:state.user.id,resolved:false}));
    if (epoch!==state.epoch) return;
    $('simulation-dialog').close(); toast('Sample event added. No device action was taken.');
    await loadView();
  } catch { if (epoch===state.epoch) message('simulation-message','We couldn\u2019t save the sample. Please try again.'); }
  finally { busy(form,false); }
}
let onboardDraft={name:'',relationship:'',devices:''};
function startOnboarding() {
  state.onboardStep=0; state.consent=false; onboardDraft={name:'',relationship:'',devices:''};
  renderOnboarding(); showDialog('onboarding-dialog');
}
function captureOnboarding() {
  if ($('ob-name')) onboardDraft={name:$('ob-name').value,relationship:$('ob-relationship').value,devices:$('ob-devices').value};
}
function renderOnboarding() {
  const step=state.onboardStep;
  $('onboarding-step-label').textContent='Step '+(step+1)+' of 4';
  document.querySelectorAll('.ob-progress span').forEach((el,i)=>el.classList.toggle('active',i<=step));
  const next='<button class="btn btn-primary" data-action="ob-next">Continue'+icon('arrow-right')+'</button>';
  const back='<button class="btn btn-secondary" data-action="ob-back">'+icon('arrow-left')+'Back</button>';
  let content='';
  if (step===0) content=icon('heart-handshake')+'<h2 id="onboarding-title" tabindex="-1">Welcome to your family space</h2><p>You\u2019re here because someone matters to you. We\u2019re glad you\u2019re here, too.</p><p>Let\u2019s create a profile together. Adding a profile doesn\u2019t put anything on their device.</p><div class="dialog-actions">'+next+'</div>';
  if (step===1) content=icon('hand-heart')+'<h2 id="onboarding-title" tabindex="-1">With them. Never behind their back.</h2><p>Your loved one deserves to understand what Proteva does and to choose it for themselves.</p><label class="consent"><input type="checkbox" id="ob-consent" '+(state.consent?'checked':'')+'><span>I\u2019ll involve my loved one and get their agreement before setting up device protection.</span></label><div id="ob-consent-message" class="message" role="alert" hidden></div><div class="dialog-actions">'+back+next+'</div>';
  if (step===2) content='<h2 id="onboarding-title" tabindex="-1">Who are you looking out for?</h2><p>A few details now. You can add more later.</p><form id="onboarding-form"><div id="ob-message" class="message" role="alert" hidden></div><div class="field"><label for="ob-name">Their name</label><input id="ob-name" value="'+esc(onboardDraft.name)+'" required maxlength="100" placeholder="e.g. Rose"></div><div class="field"><label for="ob-relationship">Relationship <span class="optional">(optional)</span></label><select id="ob-relationship">'+relationshipOptions+'</select></div><div class="field"><label for="ob-devices">Devices <span class="optional">(optional)</span></label><input id="ob-devices" value="'+esc(onboardDraft.devices)+'" maxlength="160" placeholder="e.g. iPhone, iPad"></div><div class="dialog-actions"><button type="button" class="btn btn-secondary" data-action="ob-back">Back</button><button class="btn btn-primary" type="submit">Add &amp; continue</button></div></form>';
  if (step===3) content=icon('circle-check')+'<h2 id="onboarding-title" tabindex="-1">A thoughtful first step</h2><p>'+esc(onboardDraft.name)+'\u2019s profile is ready. Device protection is not active yet.</p><p>When you\u2019re both ready, open their page under Family to set up their iPhone. Device protection is part of the paid plans.</p><div class="dialog-actions"><button class="btn btn-primary" data-action="ob-finish">Go to my dashboard</button></div>';
  $('onboarding-content').innerHTML='<div class="ob-step">'+content+(step<3?'<button class="btn btn-quiet full" data-action="ob-skip">I\u2019ll finish later</button>':'')+'</div>';
  if ($('ob-relationship')) $('ob-relationship').value=onboardDraft.relationship;
  icons(); $('onboarding-title').focus();
}
async function onboardAdd(event) {
  event.preventDefault(); captureOnboarding();
  const form=event.target, epoch=state.epoch;
  if (form.getAttribute('aria-busy')==='true') return;
  const name=onboardDraft.name.trim();
  if (!name) return message('ob-message','Please enter their name.');
  busy(form,true); $('onboarding-dialog').dataset.saving='true';
  try {
    await result(sb.from('protected_people').insert({user_id:state.user.id,name,relationship:onboardDraft.relationship||null,devices:onboardDraft.devices.trim()||null,protection_level:'standard'}));
    if (epoch!==state.epoch) return;
    onboardDraft.name=name; state.onboardStep=3; renderOnboarding();
  } catch(error) { if (epoch===state.epoch) message('ob-message',errorText(error,'We couldn\u2019t add this person. Your details are still here; please try again.')); }
  finally { busy(form,false); delete $('onboarding-dialog').dataset.saving; }
}
async function finishOnboarding() {
  if ($('onboarding-dialog').dataset.saving==='true') return;
  try { localStorage.setItem('proteva_onboarded:'+state.user.id,'1'); } catch { /* Optional local preference. */ }
  $('onboarding-dialog').close();
  await navigate('dashboard');
}
async function checkScam(event) {
  event.preventDefault();
  const form=event.currentTarget, epoch=state.epoch;
  if (form.getAttribute('aria-busy')==='true') return;
  const input=$('checker-input').value.trim();
  if (checkerPeopleLoading) { message('checker-person-message','Please wait while family members load.'); return; }
  if (photoLoading) { message('checker-result','Please wait for the photo to finish loading.'); return; }
  if (input.length>4000 || (input.length<3 && !checkerImage)) { message('checker-result','Add a message with 3 to 4,000 characters or a photo.'); return; }
  const image=checkerImage;
  const personId=$('checker-person').disabled?null:($('checker-person').value || null);
  busy(form,true); $('checker-thinking').hidden=false; $('checker-result').replaceChildren(); $('checker-result').className='checker-result';
  const controller=new AbortController();
  checkerController=controller;
  const timeout=setTimeout(()=>controller.abort(),35000);
  try {
    const {data,error}=await sb.auth.getSession();
    if (epoch!==state.epoch) return;
    if (error || !data.session) throw new Error('Please sign in again to check a message.');
    const response=await fetch('/api/check-scam',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+data.session.access_token},body:JSON.stringify({message:input,...(image?{image}:{}),person_id:personId}),signal:controller.signal});
    if (!response.ok) {
      const errors={400:'Please check your message or choose a valid JPG, PNG, GIF, or WEBP image.',404:'That family member is no longer available. Choose another person or check without linking.',413:'Please choose an image no larger than 3MB.',429:'You\u2019ve made several checks. Please wait a minute and try again.',401:'Please sign in again to check a message.'};
      // A long Retry-After means the durable daily limit, not a short burst limit.
      if (response.status===429 && Number(response.headers.get('Retry-After'))>120) {
        const body=await response.json().catch(()=>({}));
        throw Object.assign(new Error('Today’s message-check limit has been reached. Please try again tomorrow.'),{dailyLimit:true,links:body.links});
      }
      throw new Error(errors[response.status] || 'The checker is unavailable right now. Please try again in a moment.');
    }
    const parsed=await response.json();
    if (epoch!==state.epoch) return;
    const r=parsed.result;
    if (!r || !['danger','caution','safe'].includes(r.verdict) || !['headline','why','whatToDo'].every(k=>typeof r[k]==='string' && r[k].trim() && r[k].length<=2000)) throw new Error('We couldn\u2019t read the result. Please try again.');
    $('checker-result').innerHTML='<div class="verdict '+r.verdict+'"><h2>'+esc(r.verdict==='safe'?'No obvious warning signs':r.headline)+'</h2></div><section class="result-section"><h3>What we noticed</h3><p>'+esc(r.why)+'</p></section><section class="result-section"><h3>Your next step</h3><p>'+esc(r.whatToDo)+'</p></section>'+linkReport(parsed.links)+(r.verdict==='safe'?'<p class="help-text">This does not verify who sent the message or whether a link is safe. Confirm independently before sharing information or money.</p>':'');
    clearLinkPreview();
    $('checker-result').focus();
    const saved=document.createElement('p');
    saved.className='help-text';
    saved.textContent=parsed.historySaved===true?'Assessment saved to History.':'This assessment could not be saved to History. You can still read it here.';
    $('checker-result').append(saved);
    const check={...r,what_to_do:r.whatToDo,...parsed.check,id:parsed.check?.id || crypto.randomUUID(),person_id:personId,saved:parsed.historySaved===true && !!parsed.check?.id};
    $('checker-result').insertAdjacentHTML('beforeend',checkControls(check));
    icons();
    clearCheckerImage();
  } catch(error) {
    if (epoch===state.epoch) $('checker-result').innerHTML='<div class="message error" role="alert"><strong>We couldn\u2019t check this message.</strong><p>'+esc(error.name==='AbortError'?'The check took too long. Please try again.':error.message)+'</p><p>Avoid links or payments until you can verify the request independently.</p>'+(error.dailyLimit?'<button class="btn btn-secondary" type="button" data-action="upgrade">'+icon('sparkles')+'Get more checks</button>':'')+'</div>'+(error.dailyLimit?linkReport(error.links):'');
    if (epoch===state.epoch && error.dailyLimit) icons();
  } finally {
    clearTimeout(timeout);
    if (epoch===state.epoch) { busy(form,false); $('checker-thinking').hidden=true; loadUsage(); }
  }
}
document.addEventListener('click', async event => {
  const button=event.target.closest('button');
  if (!button || button.disabled) return;
  try {
    if (button.dataset.view) await navigate(button.dataset.view);
    if (button.dataset.person) { state.person=button.dataset.person; await navigate('person'); }
    if (button.dataset.edit) openMember(button.dataset.edit);
    if (button.dataset.delete) confirmDelete(button.dataset.delete);
    if (button.dataset.archive) await archive(button.dataset.archive,button);
    if (button.dataset.talk) openConversation(button.dataset.talk);
    if (button.dataset.checkPerson) { suggestedPerson=button.dataset.checkPerson; await navigate('checker'); }
    if (button.dataset.close) closeDialog(button.dataset.close);
    if (button.dataset.notifyPlan) await notifyPlan(button);
    if (button.dataset.deviceSetup) await startDeviceSetup(button,{personId:button.dataset.deviceSetup,name:button.dataset.personName});
    if (button.dataset.setupAgain!==undefined && setupLink) await startDeviceSetup(button,setupLink);
    if (button.dataset.deviceRename) openRename(button);
    if (button.dataset.allow) openAllow(button);
    if (button.dataset.unallow) await blockAgain(button);
    if (button.dataset.deviceShow && setupLinks.has(button.dataset.deviceShow)) openSetup(setupLinks.get(button.dataset.deviceShow));
    if (button.dataset.deviceRemove) await removeDevice(button);
    if (button.dataset.password) {
      const input=$(button.dataset.password), show=input.type==='password';
      input.type=show?'text':'password';
      button.setAttribute('aria-label',show?'Hide password':'Show password');
      button.title=show?'Hide password':'Show password';
      button.innerHTML=icon(show?'eye-off':'eye'); icons();
    }
    switch(button.dataset.action) {
      case 'logout': await logout(); break;
      case 'delete-account': $('account-delete-form').reset(); message('account-delete-message'); showDialog('account-delete-dialog'); break;
      case 'add-member': openMember(); break;
      case 'retry': await loadView(); break;
      case 'more': state.limit+=20; await loadView(); break;
      case 'simulate': await openSimulation(); break;
      case 'upgrade': setMobile(false); await openUpgrade(); break;
      case 'ob-next':
        if (state.onboardStep===1) {
          state.consent=$('ob-consent').checked;
          if (!state.consent) { message('ob-consent-message','Please confirm that you will set up together.'); return; }
        }
        state.onboardStep++; renderOnboarding(); break;
      case 'ob-back': captureOnboarding(); state.onboardStep--; renderOnboarding(); break;
      case 'ob-finish':
      case 'ob-skip': await finishOnboarding(); break;
    }
  } catch { toast('Something interrupted that action. Please try again.'); }
});
$('auth-form').addEventListener('submit',handleAuth);
$('auth-toggle').addEventListener('click',()=>setAuthMode(!state.signup));
$('forgot-password').addEventListener('click',forgotPassword);
$('password-form').addEventListener('submit',changePassword);
$('account-delete-form').addEventListener('submit',deleteAccount);
$('member-form').addEventListener('submit',saveMember);
$('member-relationship').addEventListener('change',updateRelationship);
$('member-birthyear').max=String(new Date().getFullYear());
$('delete-confirm').addEventListener('click',deleteMember);
$('simulation-form').addEventListener('submit',simulate);
$('checker-form').addEventListener('submit',checkScam);
$('copy-conversation').addEventListener('click',copyConversation);
$('share-conversation').addEventListener('click',shareConversation);
$('device-dialog').addEventListener('close',stopSetupWatch);
$('allow-confirm').addEventListener('click',confirmAllow);
$('device-code-again').addEventListener('click',()=>{ setupCodeShown=true; renderSetup(); });
for (const way of document.querySelectorAll('[name="device-way"]')) way.addEventListener('change',()=>showSetupWay(way.value));
$('device-finish-form').addEventListener('submit',async event=>{
  event.preventDefault();
  if (await saveDeviceName(setupLink?.id,$('device-finish-name').value,'device-message')) message('device-message','Name saved.','success');
});
$('device-name-form').addEventListener('submit',async event=>{
  event.preventDefault();
  if (await saveDeviceName(renaming,$('device-name-input').value,'device-name-message')) { $('device-name-dialog').close(); toast('Device renamed.'); }
});
  $('copy-device-link').addEventListener('click',copyDeviceLink);
$('share-device-link').addEventListener('click',shareDeviceLink);
document.addEventListener('change',event=>{ if (event.target.matches('[data-followup]')) setFollowup(event.target); });
$('alert-settings').addEventListener('change',event=>{ if (event.target.name==='block-alerts') saveAlertSetting(event.target); else if (event.target.id==='weekly-report') saveWeeklyReport(event.target); });
$('checker-input').addEventListener('input',()=>{ $('checker-count').textContent=$('checker-input').value.length.toLocaleString()+' / 4,000 characters'; scheduleLinkPreview(); });
// ---- Scam checker: photo attachment ----
function clearCheckerImage() {
  photoRevision++; photoLoading=false;
  checkerImage=null;
  $('checker-input').required=true;
  const inp=$('checker-photo-input'); if (inp) inp.value='';
  const prev=$('checker-photo-preview'); if (prev) { prev.replaceChildren(); prev.hidden=true; }
}
async function handleCheckerPhoto(event) {
  const file=event.target.files && event.target.files[0];
  if (!file) return;
  clearCheckerImage();
  const revision=photoRevision, epoch=state.epoch;
  const msg=$('checker-result');
  if (!IMAGE_TYPES.includes(file.type)) { msg.innerHTML='<div class="message error" role="alert"><strong>That file type isn\u2019t supported.</strong><p>Please choose a JPG, PNG, GIF, or WEBP image.</p></div>'; return; }
  if (file.size > MAX_IMAGE_BYTES || !file.size) { msg.innerHTML='<div class="message error" role="alert"><strong>That image cannot be attached.</strong><p>Please choose a nonempty image no larger than 3MB.</p></div>'; return; }
  photoLoading=true;
  const dataUrl=await new Promise((resolve,reject)=>{ const r=new FileReader(); r.onload=()=>resolve(r.result); r.onerror=()=>reject(new Error('read failed')); r.readAsDataURL(file); }).catch(()=>null);
  if (revision!==photoRevision || epoch!==state.epoch) return;
  photoLoading=false;
  if (!dataUrl || typeof dataUrl!=='string' || dataUrl.indexOf(',')===-1) { message('checker-result','We could not read that photo. Please choose it again.'); return; }
  checkerImage={ media_type:file.type, data:dataUrl.slice(dataUrl.indexOf(',')+1) };
  $('checker-input').required=false;
  msg.replaceChildren();
  const prev=$('checker-photo-preview');
  if (prev) {
    prev.replaceChildren();
    const img=document.createElement('img'); img.src=dataUrl; img.alt='Selected image preview'; img.className='checker-thumb';
    const remove=document.createElement('button'); remove.type='button'; remove.className='btn btn-quiet'; remove.textContent='Remove photo'; remove.addEventListener('click',clearCheckerImage);
    prev.append(img,remove); prev.hidden=false;
  }
}
{
  const photoInput=$('checker-photo-input');
  const photoBtn=$('checker-photo-btn');
  if (photoInput) photoInput.addEventListener('change',handleCheckerPhoto);
  if (photoBtn && photoInput) photoBtn.addEventListener('click',()=>photoInput.click());
}

$('onboarding-dialog').addEventListener('submit',event=>{ if (event.target.id==='onboarding-form') onboardAdd(event); });
$('onboarding-dialog').addEventListener('cancel',event=>{ event.preventDefault(); finishOnboarding(); });
for (const dialog of document.querySelectorAll('dialog:not(#onboarding-dialog)')) {
  dialog.addEventListener('cancel',event=>{
    if (dialog.querySelector('[aria-busy="true"]') || (dialog.id==='delete-dialog'&&pending.has('delete'))) event.preventDefault();
  });
}
$('account-btn').addEventListener('click',event=>{
  event.stopPropagation();
  const open=$('account-menu').hidden;
  $('account-menu').hidden=!open; $('account-btn').setAttribute('aria-expanded',String(open));
  if (open) $('account-menu').querySelector('button').focus();
});
document.addEventListener('click',event=>{ if (!event.target.closest('#account-menu')&&!event.target.closest('#account-btn')) closeMenu(); });
$('mobile-menu').addEventListener('click',()=>{
  const open=!$('sidebar').classList.contains('open');
  setMobile(open);
  if (open) $('sidebar').querySelector('.nav-item').focus();
});
$('nav-backdrop').addEventListener('click',()=>{ setMobile(false); $('mobile-menu').focus(); });
document.addEventListener('keydown',event=>{
  if (event.key==='Escape') {
    if (!$('account-menu').hidden) { closeMenu(); $('account-btn').focus(); }
    if ($('sidebar').classList.contains('open')) { setMobile(false); $('mobile-menu').focus(); }
  }
  if (event.key==='Tab' && $('sidebar').classList.contains('open') && matchMedia('(max-width:800px)').matches) {
    const focusable=[...$('sidebar').querySelectorAll('a,button')];
    const first=focusable[0], last=focusable.at(-1);
    if (event.shiftKey&&document.activeElement===first) { last.focus(); event.preventDefault(); }
    if (!event.shiftKey&&document.activeElement===last) { first.focus(); event.preventDefault(); }
  }
});
$('theme-toggle').checked=document.documentElement.dataset.theme==='dark';
matchMedia('(max-width:800px)').addEventListener('change',()=>setMobile(false));
setMobile(false);
$('theme-toggle').addEventListener('change',()=>{
  const theme=$('theme-toggle').checked?'dark':'light';
  document.documentElement.dataset.theme=theme;
  try { localStorage.setItem('proteva_theme',theme); } catch { /* Theme still works without storage. */ }
});
icons();
if (!sb) {
  message('auth-message','Proteva could not start. Please refresh this page.');
} else {
  sb.auth.onAuthStateChange((event,session)=>{
    // Supabase holds an auth lock in this callback; run async work after it returns.
    setTimeout(()=>{
      if (event==='SIGNED_OUT') clearSession();
      if (event==='PASSWORD_RECOVERY'&&session) enterApp(session.user,true);
      if (event==='SIGNED_IN'&&session&&!state.user) enterApp(session.user);
    },0);
  });
  sb.auth.getSession().then(({data,error})=>{
    if (error) throw error;
    if (data.session) return enterApp(data.session.user);
  }).catch(()=>message('auth-message','We couldn\u2019t restore your session. Please sign in again.'));
}
