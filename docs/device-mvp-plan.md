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

### Private iPhone delivery test

Use a dedicated Supabase project and a Vercel preview protected by Vercel Authentication. In a fresh test database, apply `device/private-preview/schema.sql` before the device-event migration. Use synthetic caregiver accounts and family records. Configure Supabase Auth for the preview URL and create confirmed test users through Supabase Auth.

1. From a fresh source checkout, set `PROTEVA_TEST_SUPABASE_URL` and `PROTEVA_TEST_SUPABASE_PUBLIC_KEY` to the isolated test project’s origin and publishable key. Run `node scripts/prepare-device-preview.mjs app ../proteva-private-preview` to create the deployable copy. This binds both the browser and server to the test project.
2. Link the generated directory to a private Vercel preview project. Put the isolated project’s secret key in the Preview server environment as `SUPABASE_SECRET_KEY` and set `DEVICE_INGEST_ENABLED=true` there. Deploy a preview and confirm it requires Vercel Authentication from a signed-out browser.
3. Back in the source checkout, run `node scripts/prepare-device-preview.mjs safari ../proteva-safari-test https://YOUR-PREVIEW-ORIGIN` using the exact protected deployment origin. On a Mac, run `xcrun safari-web-extension-packager ../proteva-safari-test --ios-only --app-name "Proteva Warning Test"`. Build and install through Xcode, then allow the extension on that preview origin in Safari.
4. Sign in to the private caregiver dashboard, add a synthetic family member, and use **Pair a test device**. Save the installation ID, then privately transfer the device token to the Safari extension popup. The extension keeps the token in the popup and active request only.
5. In iPhone Safari, sign in to Vercel on the preview and open `/device-test.html#proteva-warning-test` there. With the warning visible, open **Proteva Warning Test** in Safari’s extensions menu, paste the token, and tap **Send warning**. Reload the caregiver dashboard and verify the synthetic family member has exactly one new warning. Retry the same warning if delivery is uncertain.
6. Revoke the installation from the pairing page. Reopen the fixture to generate a fresh event and confirm the revoked token cannot send it. Turn off the extension when finished.

The extension sends only an event UUID and the fixed warning type. The private preview exercises the caregiver dashboard and API without using production family data.
