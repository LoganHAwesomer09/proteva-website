# First real device event: private test plan

The caregiver dashboard is a prototype. No device protection is active. The API in this branch is an **inactive foundation** for a private test; it must not be described as a launched safety service.

## Scope

Build one consent-based iPhone test: a visible installation, a warning or block on a known test page, and an accurate, plain-language event in the caregiver dashboard. No messages, emails, browsing history, URLs, or arbitrary device text are sent to Proteva. The device submits only an event ID and one of two fixed action types.

An Apple Safari content blocker can block declaratively but cannot report which requests it blocked to its host app. Therefore, a content blocker alone cannot honestly produce a per-block dashboard event. Prototype the device mechanism and verify an observable signal before using `risky_site_blocked`; otherwise report only a warning that the device actually showed. The backend accepts the two fixed types for controlled testing, not as proof that an action occurred.

## Server contract (private testing only)

1. Apply `supabase/migrations/20260929171935_device_event_ingestion.sql` to the **correct project**, after checking the live `protected_people` and `activity` schema and backing up the database. Do not run it against production until ownership and cascade policies are reviewed.
2. Store a new Supabase secret key in the Vercel server environment as `SUPABASE_SECRET_KEY`. Do not put it in `assets/`, a device binary, Git, or a URL. Set `DEVICE_INGEST_ENABLED=true` only in the private test deployment after the migration and policies are verified. With the flag absent or false, both endpoints return unavailable.
3. A signed-in caregiver calls `POST /api/device-pair` with `{"action":"create","personId":"<uuid>"}` and their Supabase access token. The server checks ownership and returns a one-time `deviceToken` and `installationId`. Transfer the token to a device through an explicit, consent-based setup flow. It is shown once and stored as a SHA-256 hash on the server.
4. An enrolled device calls `POST /api/device-event` with `Authorization: Bearer <deviceToken>` and `{"eventId":"<new uuid>","type":"risky_site_warning"}` (or `risky_site_blocked` only if genuinely blocked). The server generates the display text and stores an activity row linked to the enrolled person. Retry with the same event ID to avoid duplicate activity.
5. To revoke, the caregiver calls `POST /api/device-pair` with `{"action":"revoke","installationId":"<uuid>"}`. A revoked token can no longer add events. Keep tokens out of logs.

These APIs use a small per-instance burst limit. Before wider testing, add durable per-device quotas, anomaly monitoring, and a robust pairing UI. A lost token must be revoked and replaced. Do not rely on this endpoint alone for a paid launch.

## Acceptance check

- Verify signed-in caregiver ownership, unauthorized and revoked device rejection, event idempotency, and another family's data isolation against the live test database.
- Install the device experience with the protected person present; clearly show how to turn it off and remove it.
- Trigger one known safe test fixture and confirm the device action really happened, then confirm the caregiver event describes only that action. Verify no personal URL or message entered the event request or server logs.
- Test offline retries and revocation. Check auth email and recovery, RLS, and the existing scam checker separately before inviting families.

### Repeatable server check

Once the private app points to a separate Supabase environment and the migration is applied there, run `node --env-file=.env.device-test.local scripts/device-smoke.mjs`. Keep this local file out of Git. It needs these values from that test environment:

- `DEVICE_TEST_APP_URL` and `DEVICE_TEST_SUPABASE_URL` for the app and database origins.
- `DEVICE_TEST_SUPABASE_PUBLIC_KEY` for the Supabase publishable or anon key.
- `DEVICE_TEST_OWNER_TOKEN` and `DEVICE_TEST_OTHER_TOKEN` for two different signed-in synthetic caregiver accounts.
- `DEVICE_TEST_PERSON_ID` for a synthetic family member belonging to the owner account.

Each run creates one synthetic warning and revokes its temporary installation. The check verifies duplicate handling and that only the owner can read the warning. The separate physical iPhone check still verifies that the device showed the warning.

## Platform decision

Apple's Safari content-blocking and web-extension APIs have different visibility and packaging rules. Validate the chosen path on a physical iPhone before promising real-time blocking, app-install monitoring, remote-access detection, or system-wide coverage. These other protections are future work.

### Safari warning prototype

The private fixture is in `device/safari-warning/`. The extension has access to the example domain only. It shows a dismissible test warning on the exact fixture URL and displays a sample event only when the tester requests it. The extension has no server connection.

1. On a Mac with Xcode, package the folder with `xcrun safari-web-extension-packager device/safari-warning --ios-only --app-name "Proteva Warning Test"`. Follow Apple's [packaging guide](https://developer.apple.com/documentation/safariservices/packaging-a-web-extension-for-safari) and [device testing guide](https://developer.apple.com/documentation/safariservices/running-your-safari-web-extension) for signing and running it on a test iPhone.
2. Enable the test extension in Safari and grant access to `example.org`. Open `https://example.org/#proteva-warning-test`. Confirm the warning is visible and that **Dismiss** closes it. Open the bare `https://example.org/` and confirm there is no warning.
3. Reopen the fixture and use **Show test event**. Confirm the sample contains only a UUID `eventId` and `type: risky_site_warning`. Toggling the preview reuses the same event ID.
4. Turn off the extension in Safari, revisit the fixture, and confirm it opens without the test warning. Remove the test app when finished.

Private end-to-end verification still needs a test deployment, device enrollment, and delivery of the warning event to the caregiver dashboard.
