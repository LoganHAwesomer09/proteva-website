// The one-time setup code arrives in the #fragment, which browsers never send to servers.
// It is sent to Proteva only to ask how far setup has got, and to download the profile
// once the person chooses to turn protection on.
const $ = id => document.getElementById(id);
const code = location.hash.slice(1);
const valid = /^[A-Za-z0-9_-]{43}$/.test(code);
// On iPhone and iPad only Safari can install a configuration profile. Other browsers and
// the mini browsers inside apps (Gmail, Google, Facebook...) silently do nothing.
const ua = navigator.userAgent;
const appleMobile = /iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1);
const notSafari = appleMobile && (/CriOS|FxiOS|EdgiOS|OPiOS|OPT\/|DuckDuckGo|YaBrowser|GSA\/|FBAN|FBAV|Instagram|LinkedInApp|Snapchat|Line\/|Twitter|GmailApp|Outlook-iOS/.test(ua) || !/Safari\//.test(ua));
const canInstall = appleMobile && !notSafari;

let state = 'waiting', timer = null, watchUntil = 0, checking = false;

function render() {
  const done = valid && state === 'protected', gone = valid && state === 'gone';
  $('setup-missing').hidden = valid;
  $('setup-gone').hidden = !gone;
  $('setup-done').hidden = !done;
  $('setup-safari').hidden = !(valid && notSafari && !done && !gone);
  $('setup-computer').hidden = !(valid && !appleMobile && !done && !gone);
  $('setup-form').hidden = !(valid && canInstall && !done && !gone);
  $('setup-next').hidden = !(valid && canInstall && state === 'downloaded');
  $('setup-button').textContent = state === 'downloaded' ? 'Download again' : 'Download protection';
}

// A failed check changes nothing: setup works without it.
async function check() {
  if (checking || state === 'protected' || state === 'gone') return;
  checking = true;
  try {
    const response = await fetch('/api/device-status', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code, opened: canInstall }), signal: AbortSignal.timeout(8000) });
    const next = response.ok ? (await response.json()).state : null;
    // Once Download has been tapped, stay on the install step even if this answer is older.
    if (['downloaded', 'protected', 'gone'].includes(next) && next !== state) {
      state = next;
      render();
      if (state === 'protected') $('setup-done').focus();
    }
  } catch { /* offline or busy: try again on the next check */ }
  checking = false;
}
function watch() {
  watchUntil = Date.now() + 20 * 60000;
  timer ??= setInterval(() => {
    if (Date.now() > watchUntil || state === 'protected' || state === 'gone') { clearInterval(timer); timer = null; return; }
    if (!document.hidden) check();
  }, 4000);
}

render();
if (valid) {
  check().then(() => { if (state === 'downloaded') watch(); });
  // Coming back from Settings: check straight away.
  document.addEventListener('visibilitychange', () => { if (!document.hidden) check(); });
}
// Pasting a new link into the same tab only changes the #fragment.
addEventListener('hashchange', () => location.reload());

$('setup-consent').addEventListener('change', () => { $('setup-button').disabled = !$('setup-consent').checked; });
$('setup-form').addEventListener('submit', event => {
  event.preventDefault();
  if (!$('setup-consent').checked) return;
  state = 'downloaded';
  render();
  $('setup-next').scrollIntoView();
  watch();
  // A plain navigation is what Safari expects for a profile: it then asks to Allow it.
  location.href = '/api/device-profile?code=' + encodeURIComponent(code);
});
for (const copy of document.querySelectorAll('[data-copy-link]')) copy.addEventListener('click', async () => {
  try { await navigator.clipboard.writeText(location.href); copy.textContent = 'Link copied'; }
  catch { copy.textContent = 'Copy it from the address bar'; }
});
