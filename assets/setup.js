// The one-time setup code arrives in the #fragment, which browsers never send to servers.
// It is sent to /api/device-profile only when the person chooses to turn protection on.
const code = location.hash.slice(1);
const valid = /^[A-Za-z0-9_-]{43}$/.test(code);
// On iPhone and iPad only Safari can install a configuration profile. Other browsers and
// the mini browsers inside apps (Gmail, Google, Facebook...) silently do nothing.
const ua = navigator.userAgent;
const appleMobile = /iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1);
const notSafari = appleMobile && (/CriOS|FxiOS|EdgiOS|OPiOS|OPT\/|DuckDuckGo|YaBrowser|GSA\/|FBAN|FBAV|Instagram|LinkedInApp|Snapchat|Line\/|Twitter|GmailApp|Outlook-iOS/.test(ua) || !/Safari\//.test(ua));

document.getElementById('setup-missing').hidden = valid;
document.getElementById('setup-safari').hidden = !(valid && notSafari);
document.getElementById('setup-form').hidden = !valid;
if (valid) document.getElementById('setup-code').value = code;
const consent = document.getElementById('setup-consent');
const button = document.getElementById('setup-button');
consent.addEventListener('change', () => { button.disabled = !consent.checked; });
document.getElementById('setup-form').addEventListener('submit', event => {
  event.preventDefault();
  if (!consent.checked) return;
  // A plain navigation is what Safari expects for a profile: it then asks to Allow it.
  location.href = '/api/device-profile?code=' + encodeURIComponent(code);
});
document.getElementById('setup-copy').addEventListener('click', async () => {
  const copy = document.getElementById('setup-copy');
  try { await navigator.clipboard.writeText(location.href); copy.textContent = 'Link copied'; }
  catch { copy.textContent = 'Copy it from the address bar'; }
});
