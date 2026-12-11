import { SUPABASE_URL, SUPABASE_ANON_KEY } from './config.js';

const client = globalThis.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY);
const enroll = document.querySelector('#enroll');
const revoke = document.querySelector('#revoke');
const person = document.querySelector('#person');
const installation = document.querySelector('#installation');
const credential = document.querySelector('#credential');
const deviceToken = document.querySelector('#device-token');
const status = document.querySelector('#pairing-status');
const enrollButton = enroll.querySelector('button');
const revokeButton = revoke.querySelector('button');
let activeInstallation = '';
let busy = false;

function updateButtons() {
  enrollButton.disabled = busy || !person.options.length || !!activeInstallation;
  revokeButton.disabled = busy;
}

async function perform(action, data) {
  const { data: { session } } = await client.auth.getSession();
  if (!session) throw new Error('Sign in through the caregiver dashboard and return to this page.');
  const response = await fetch('/api/device-pair', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + session.access_token },
    credentials: 'same-origin',
    redirect: 'error',
    body: JSON.stringify({ action, ...data })
  });
  if (!response.ok) throw new Error(action === 'create'
    ? 'Proteva could not create a device token. Check the test account and preview setup.'
    : 'Proteva could not revoke that installation. Check the ID and test account.');
  return response.json();
}

function submit(form, handler) {
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (busy) return;
    busy = true;
    updateButtons();
    status.textContent = 'Working…';
    try {
      await handler();
    } catch {
      status.textContent = 'The request could not be completed. Check your sign-in and preview setup, then try again.';
    } finally {
      busy = false;
      updateButtons();
    }
  });
}

submit(enroll, async () => {
  if (activeInstallation || !person.value) return;
  const result = await perform('create', { personId: person.value });
  if (!result.installationId || !result.deviceToken) throw new Error('Invalid enrollment response.');
  activeInstallation = result.installationId;
  installation.value = activeInstallation;
  deviceToken.value = result.deviceToken;
  credential.hidden = false;
  status.textContent = 'Test device paired. Save the installation ID so you can revoke it later.';
});

submit(revoke, async () => {
  const id = installation.value.trim();
  const result = await perform('revoke', { installationId: id });
  if (!result.revoked) throw new Error('Invalid revocation response.');
  if (id === activeInstallation) {
    activeInstallation = '';
    deviceToken.value = '';
    credential.hidden = true;
  }
  installation.value = activeInstallation;
  status.textContent = 'Test device revoked.';
});

try {
  const { data: { user } } = await client.auth.getUser();
  if (user && !user.is_anonymous) {
    const { data, error } = await client.from('protected_people').select('id,name').eq('user_id', user.id).order('name');
    if (error) throw error;
    for (const member of data) person.add(new Option(member.name, member.id));
    status.textContent = data.length ? '' : 'Add a synthetic family member from the dashboard first.';
  } else {
    status.textContent = 'Sign in through the caregiver dashboard to pair a test device.';
  }
} catch {
  status.textContent = 'Could not load family members. Refresh this page to try again.';
}
updateButtons();
