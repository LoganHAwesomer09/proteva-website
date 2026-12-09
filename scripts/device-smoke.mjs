import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { SUPABASE_URL } from '../assets/config.js';

function required(name) {
  const value = process.env[name]?.trim();
  assert.ok(value, `Set ${name} before running the private device test.`);
  return value;
}

function origin(name) {
  const url = new URL(required(name));
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  assert.ok(url.protocol === 'https:' || (loopback && url.protocol === 'http:'), `${name} requires HTTPS or local HTTP.`);
  assert.equal(url.href, `${url.origin}/`, `${name} requires an origin without credentials, a path, or a query.`);
  return url.origin;
}

async function run() {
  const app = origin('DEVICE_TEST_APP_URL');
  const database = origin('DEVICE_TEST_SUPABASE_URL');
  assert.ok(database !== new URL(SUPABASE_URL).origin, 'Use a separate Supabase project for this test.');
  const publicKey = required('DEVICE_TEST_SUPABASE_PUBLIC_KEY');
  const owner = required('DEVICE_TEST_OWNER_TOKEN');
  const other = required('DEVICE_TEST_OTHER_TOKEN');
  const personId = required('DEVICE_TEST_PERSON_ID');
  assert.ok(/^[0-9a-f-]{36}$/i.test(personId), 'Use the UUID of an existing synthetic family member.');

  async function request(base, route, token, body) {
    const headers = { Authorization: `Bearer ${token}` };
    if (base === database) headers.apikey = publicKey;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    return fetch(new URL(route, base), {
      method: body === undefined ? 'GET' : 'POST',
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: 'error',
      signal: AbortSignal.timeout(15000)
    });
  }

  async function expect(response, status, label) {
    assert.equal(response.status, status, `${label} returned HTTP ${response.status}; expected ${status}.`);
    return response.json();
  }

  async function account(token, label) {
    const user = await expect(await request(database, '/auth/v1/user', token), 200, label);
    assert.ok(user.id && !user.is_anonymous, `${label} must be a signed-in test account.`);
    return user.id;
  }

  const [ownerId, otherId] = await Promise.all([account(owner, 'Owner session'), account(other, 'Second session')]);
  assert.ok(ownerId !== otherId, 'Use two separate test accounts.');

  const pair = (token, body) => request(app, '/api/device-pair', token, body);
  const event = (token, eventId) => request(app, '/api/device-event', token, { eventId, type: 'risky_site_warning' });
  const enrollment = { action: 'create', personId };
  const created = await expect(await pair(owner, enrollment), 201, 'Owner enrollment');
  assert.ok(created.installationId && created.deviceToken, 'Expected a device enrollment and one-time token.');
  const revocation = { action: 'revoke', installationId: created.installationId };
  let revoked = false;

  try {
    await expect(await pair(other, revocation), 404, 'Cross-account revocation');
    await expect(await event(randomBytes(32).toString('base64url'), randomUUID()), 401, 'Unknown device');

    const eventId = randomUUID();
    await expect(await event(created.deviceToken, eventId), 201, 'Warning submission');
    const retry = await expect(await event(created.deviceToken, eventId), 200, 'Retry with same event ID');
    assert.ok(retry.recorded && retry.duplicate, 'Expected the retry to be acknowledged as a duplicate.');

    const query = new URLSearchParams({
      device_event_id: `eq.${eventId}`,
      select: 'user_id,person_id,text,tag'
    });
    const activity = `/rest/v1/activity?${query}`;
    const [visible, hidden] = await Promise.all([
      request(database, activity, owner).then(res => expect(res, 200, 'Owner activity view')),
      request(database, activity, other).then(res => expect(res, 200, 'Second account activity view'))
    ]);
    assert.equal(visible.length, 1, 'The owner should see exactly one activity row.');
    assert.ok(visible[0].user_id === ownerId && visible[0].person_id === personId, 'Activity belongs to the wrong account or family member.');
    assert.ok(visible[0].tag === 'attention' && visible[0].text === 'A risky website needs a closer look', 'Activity must describe a warning.');
    assert.equal(hidden.length, 0, 'A second account could see the synthetic warning.');

    await expect(await pair(owner, revocation), 200, 'Owner revocation');
    revoked = true;
    await expect(await event(created.deviceToken, randomUUID()), 401, 'Revoked device');
  } finally {
    if (!revoked) {
      try {
        await expect(await pair(owner, revocation), 200, 'Cleanup revocation');
      } catch {
        console.error('Cleanup could not confirm revocation. Revoke the synthetic installation in the private environment.');
      }
    }
  }

  console.log('Passed enrollment, cross-account isolation, warning delivery, duplicate handling, and revocation.');
}

try {
  await run();
} catch (error) {
  // Network and parser errors can include untrusted response content or URLs.
  console.error(error instanceof assert.AssertionError ? error.message : 'Device test failed while reading configuration or calling the private environment.');
  process.exitCode = 1;
}
