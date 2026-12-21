import { SUPABASE_URL, SUPABASE_ANON_KEY } from './config.js';
import { $, icons, message, busy } from './ui.js';
icons();
let client=null;
function supabaseClient() {
  if (!window.supabase) throw new Error('Unavailable');
  client??=window.supabase.createClient(SUPABASE_URL,SUPABASE_ANON_KEY);
  return client;
}
// Signed-in caregivers see their current plan highlighted and a button on larger plans.
// Signed-out visitors, or any failure, leave the plain pricing cards unchanged.
async function showAccountPlan() {
  const cards=[...document.querySelectorAll('.plan[data-plan]')];
  if (!cards.length || !window.supabase) return;
  try {
    const sb=supabaseClient();
    const {data:{session}}=await sb.auth.getSession();
    if (!session) return;
    const {data,error}=await sb.rpc('get_scam_check_usage');
    const row=Array.isArray(data)?data[0]:data;
    const order=cards.map(card=>card.dataset.plan), current=order.indexOf(row?.plan);
    if (error || current<0) return;
    for (const [index,card] of cards.entries()) {
      const action=card.querySelector('.plan-action'), name=card.querySelector('h3').textContent;
      if (index===current) {
        card.classList.add('current'); card.setAttribute('aria-current','true');
        action.innerHTML='<span class="plan-current"><i data-lucide="circle-check"></i>Your current plan</span>';
      } else if (index>current) {
        const link=document.createElement('a');
        link.className='btn btn-primary'; link.href='/app.html?plans='+encodeURIComponent(card.dataset.plan);
        link.textContent='Upgrade to '+name;
        action.replaceChildren(link);
      } else continue;
      action.hidden=false;
    }
    icons();
  } catch { /* Pricing stays as plain information. */ }
}
showAccountPlan();
const form=$('waitlist-form');
if (form) form.addEventListener('submit',async event=>{
  event.preventDefault();
  if (form.getAttribute('aria-busy')==='true') return;
  message('waitlist-message');
  const email=$('waitlist-email').value.trim().toLowerCase();
  busy(form,true); $('join-btn').textContent='Joining...';
  try {
    const sb=supabaseClient();
    const {error}=await sb.from('waitlist').insert({email});
    if (error && error.code!=='23505') throw error;
    form.hidden=true;
    message('waitlist-message','You\u2019re on the list. We\u2019ll be in touch as Proteva takes shape.','success');
  } catch {
    message('waitlist-message','We couldn\u2019t add you just now. Please try again, or email hello@getproteva.com.');
  } finally { busy(form,false); $('join-btn').textContent='Join the waitlist'; }
});
