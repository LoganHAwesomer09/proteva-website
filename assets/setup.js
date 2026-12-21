// The one-time setup code arrives in the #fragment, which browsers never send to servers.
// It is posted to /api/device-profile only when the person chooses to turn protection on.
const code = location.hash.slice(1);
const valid = /^[A-Za-z0-9_-]{43}$/.test(code);
document.getElementById('setup-missing').hidden = valid;
document.getElementById('setup-form').hidden = !valid;
if (valid) document.getElementById('setup-code').value = code;
const consent = document.getElementById('setup-consent');
consent.addEventListener('change', () => { document.getElementById('setup-button').disabled = !consent.checked; });
