# Proteva

A dignity-first family safety prototype. Scam-site blocking for iPhone and iPad (a DNS profile) is live for testing; every other kind of device protection is still planned. Family profiles and sample activity do not activate protection by themselves.

## Start locally

Use Node.js 22 or newer and npm.

1. Clone this repository and open its folder in Cursor or your editor.
2. Run `npm ci`.
3. Run `npm run dev`.
4. Open http://127.0.0.1:4173.

The local server builds the static files when it starts. Restart it after editing. API routes are also served locally. For a live scam check, set `ANTHROPIC_API_KEY` in your environment; with Node 22 you can run `node --env-file=.env scripts/dev.mjs`. Never commit a real key.

## Verify before publishing

```sh
npm run lint
npm run check
npm test
npm run test:e2e
npm run build
npm run check:live
```

Browser tests use isolated mock accounts and never edit live Supabase data. On Windows they use installed Microsoft Edge. On other systems first run `npx playwright install chromium`. To choose a browser channel explicitly, set `PLAYWRIGHT_CHANNEL`.

`check:live` is a read-only production smoke check. It checks public pages, zero-row database reads, the plan catalog, and signed-out API/function rejection. It exits unsuccessfully when required database objects are missing. It does not sign in, save records, send email, or call the paid AI provider. Email confirmation being off is reported as a warning, not hidden behind a green service check.

## December 20, 2026 recovery

The production site was ahead of this local checkout, and the plan-based limits and performance migrations had not been applied to production. The checkout was fast-forwarded to `1c86435`, and both existing migrations were reviewed, tested, applied, and verified on Project Proteva. A quota claim under the authenticated database role succeeded in a transaction that was rolled back, leaving counters unchanged. This is not a real browser sign-in or paid AI-provider test.

Proteva Device Test was restored from inactivity and reported ACTIVE_HEALTHY with no advisor issues. Device work remains on `feature/device-event-foundation`; it was not merged into the public caregiver app or enabled as real iPhone protection.

ESLint and its vulnerable indirect dependencies were updated; npm audit reported zero known vulnerabilities. The release still requires a real signed-in check/save/reload verification and email-delivery verification. Email confirmation is off; leaked-password protection requires reviewing the account's plan and settings. These settings were not changed without a working dashboard session. Do not describe the prototype as launch-ready or as active device protection.

This is JavaScript, not TypeScript. ESLint, server tests, browser tests, accessibility checks, static-reference checks, and the build are the available checks.

## Project map

| Location | Purpose |
| --- | --- |
| `index.html` | Public story, planned pricing, waitlist |
| `app.html` | Caregiver views and accessible forms |
| `me.html` | Plain-language introduction for loved ones |
| `assets/app.js` | Auth, navigation, family data, activity, onboarding |
| `assets/styles.css` | Shared colors, controls, light/dark themes, responsive layouts |
| `assets/config.js` | Public Supabase connection settings, not a secret |
| `api/check-scam.js` | Authenticated text/photo assessment and account-scoped history save |
| `api/account-delete.js` | Password-confirmed permanent account deletion (needs the server secret key and the `account_deletion` migration) |
| `api/generate-threat.js` | Authenticated sample event, no paid provider request |
| `lib/server.js` | Request/auth validation, per-instance burst limit, daily quota claim |
| `lib/links.js` | Server entry for the free Tier 0 link checks |
| `assets/links-core.js` | Link-check rules shared by the server and the in-browser instant preview |
| `assets/link-signals.js` | Plain-language link warnings shared by server and app |
| `tests/` | Server and Playwright regression coverage |
| `scripts/` | Static build, local server, file-reference checks |
| `dist/` | Generated deployable assets; ignored by Git |

Supabase handles accounts and row-level security. Each family/activity request also scopes itself to the signed-in user's ID. The family follow-up feature requires the migration described below before deployment.

Expected protected_people fields: id, user_id, name, relationship, birth_year, devices (older device also supported for reading), protection_level, notes, created_at. Activity fields follow docs/developer-spec.md. Missing profile columns produce an explicit setup error, not a silent partial save.

## Team workflow

Keep credentials in the company password manager. Each person uses their own GitHub account and app account. Before starting, pull the latest work. Prefer one task per branch and a pull request when working concurrently. Do not have two agents edit the same files at once.

Give your AI assistant the task and point it to this README and docs/product-quality-review.md. Preserve the green/mint Proteva identity, plain-language tone, prevention-first approach, and setup-together principle. Never represent a prototype as active device protection.

Review the diff and test locally. Commit source files and the lockfile, not dist, screenshots, keys, or test output. Push normally; never force-push shared work.

## Deployment

Vercel uses vercel.json: npm run build produces dist, and root api/ files remain serverless functions. The build copies locked Supabase and Lucide browser assets locally, allowing a same-origin script policy. Only listed public assets are copied; docs, tests, source server helpers, and environment files are not published.

Configure ANTHROPIC_API_KEY in Vercel for the scam checker. ANTHROPIC_MODEL is optional and defaults to the existing claude-sonnet-4-6 model. An OpenAI API key is no longer needed for sample threats.

Supabase password recovery requires the app URL in the project's allowed redirect URLs. Turn on email confirmation and review RLS before inviting real users. The preview password screen has been removed with the owner's approval; actual caregiver access still requires Supabase sign-in.

The former client-side preview password was public. Remove any reuse of it elsewhere and rotate it wherever it was reused. Its removal from current code does not remove it from existing Git history.

Scam checks have two limits. A short burst limiter (10 per minute per account) runs in each warm serverless instance. Durable daily quotas are enforced in Postgres; see "Scam-check daily limits" below. Production RLS, email delivery, provider billing, and real device protection require separate operational verification.

## Scam-checker backend

Flow: sign in -> submit text/photo -> server verifies the Supabase user -> claim a daily quota slot -> Claude assessment -> validated result -> save assessment under that user's JWT -> show result and save status.

Photos are limited to 3 MiB, leaving room for base64 and JSON inside Vercel's 4.5 MB request limit. Browser, local server, and deployed handler share limits in assets/checker-limits.js. The handler checks image signatures and base64; the AI provider still decodes the image. Authentication, analysis, and saving share a 28-second deadline within the configured 30-second function duration.

The scam_checks table needs id, user_id, verdict, headline, why, what_to_do, snippet, was_photo, created_at, person_id, and followed_up_at. New records save an empty snippet, never the submitted message or image. Existing snippets are not deleted. AI assessments can still mention submitted details, so remove sensitive information before submitting. Provider data retention is separate from Proteva's database.

History saving uses the caller's JWT and the public Supabase key, not a service-role key. RLS must enforce user_id = auth.uid() for both INSERT and SELECT. Never relax RLS to fix a save error. The assessment remains available when saving fails, with a visible warning; the client does not retry the paid check automatically.

Before treating this as live:

1. Set ANTHROPIC_API_KEY in the Vercel project's server environment and redeploy. A Claude chat subscription does not configure this key.
2. Review scam_checks RLS and grants in Supabase. Verify two test accounts cannot read or create each other's rows.
3. Sign in with a test account, check a synthetic scam message and a redacted screenshot, then reload History to confirm both saved.
4. Confirm an unsigned request to /api/check-scam returns 401 and that failed saves never claim success.

Local automated tests mock authenticated Supabase/Claude responses; they do not prove deployed credentials, live RLS, provider billing, or real device monitoring. The Sep 29, 2026 read-only live check confirmed the three table routes were reachable (no rows requested) and unsigned scam checks returned 401. No authenticated production writes or paid model requests were made.

References: [Vercel request limits](https://vercel.com/docs/functions/limitations), [Supabase RLS](https://supabase.com/docs/guides/database/postgres/row-level-security), [Claude image inputs](https://platform.claude.com/docs/en/build-with-claude/vision).

## Family follow-up rollout

The local implementation lets a caregiver choose a family member when checking a message, see the check in that person's history, edit/copy/share a calm conversation draft, and record or undo a follow-up. The AI verdict is never changed by following up. Drafts are generated locally without another AI call, never include model-provided links, and are not sent automatically or saved to the database. Native sharing is offered only when supported; copying remains available.

Deployment prerequisite: review and apply `supabase/migrations/20261015175010_family_check_followups.sql` to Project Proteva before publishing the app code. It adds nullable person_id and followed_up_at fields, a same-account composite foreign key, ownership policies, and the security-invoker set_check_followup RPC. It assumes existing UUID IDs and existing owner-scoped SELECT/INSERT policies; confirm these against the actual database before applying. Existing checks remain unlinked. Removing a person unlinks their checks without deleting assessments.

On October 15, 2026 the reconnected Supabase management connection succeeded. The live UUID columns, owner-scoped policies, and enabled RLS were inspected, and the migration was applied successfully. Verification confirmed both new fields, authenticated follow-up updates, denied verdict updates, denied anonymous RPC execution, and security-invoker execution. The migration removes the old table-wide authenticated UPDATE grant before granting follow-up-only updates. No existing family records were changed during verification.

The new Postgres test uses development-only PGlite with synthetic accounts to execute the actual migration, verify cross-account link rejection and row isolation, exercise follow-up/undo/idempotency, and confirm assessments survive member deletion. These tests validate the migration against a modeled baseline, including the pre-existing table-wide UPDATE grant. `npm test` includes them. No production credentials or family records are needed.

After migration: check with a dedicated test account, verify the saved check is listed for only the selected person, mark follow-up, reload, undo, and confirm the verdict is unchanged. Review Supabase security advisors. The existing per-instance rate limit and other pre-launch checks remain unchanged.

The October 15 security advisor reported public/signed-in execution of `public.rls_auto_enable()` and disabled leaked-password protection. On November 10, 2026, `supabase/migrations/20261110181500_revoke_rls_auto_enable_execute.sql` removed the execute grants. The `ensure_rls` event trigger still turns on RLS for new public tables (verified with a temporary table). Leaked-password protection requires the Supabase Pro plan; the project is on the free plan, so it remains off.

Expected advisor notices after the November 10 changes: the three `scam_check_*` tables have RLS with no policies (deliberate, so browsers have no access), and signed-in users can execute `claim_scam_check` (deliberate, so the server can claim quota with the caller's session). No real signed-in production scam check or paid provider request was performed as part of this release verification.

## Scam-check daily limits

Every paid check first claims a slot through the `claim_scam_check` database function, using the caller's own session (no service-role key). Without a slot, the server makes no provider request.

Each account's daily allowance comes from its subscription plan (`scam_check_plans`; edit `daily_checks` in the table editor):

| Plan | Checks per day | Loved ones (`family_members`) | Devices each (`devices_per_person`, planned) | Price shown |
| --- | --- | --- | --- | --- |
| Free | 5 | 1 | 0 | none |
| Home | 25 | 2 | 2 | $10 / month |
| Family | 50 | 5 | 3 | $20 / month |
| Shield | Unlimited (300 fair-use ceiling) | 10 | 5 | $35 / month |

"Loved ones" are the protected people (`protected_people` rows); the caregiver's own account is never counted. `devices_per_person` (added in `20261220210000_loved_ones_and_devices.sql`) is shown on plans only; it is not enforced until device pairing ships.

`supabase/migrations/20261220190000_plan_limits_update.sql` (December 20, 2026) set these values. Plans with `unlimited = true` are shown as "Unlimited", still stop at `daily_checks` as a quiet fair-use ceiling, and are not stopped by `project_daily` unless it is 0 (the owner's off switch). The family-member limit is enforced by a database trigger when a member is added. Members added before a limit applied, or before a move to a smaller plan, are kept; only new additions are refused. A plan with an empty `family_members` value has no limit.

Accounts are on Free unless `account_plans` has a row for them. Browsers cannot read or change `account_plans`. Until billing is connected, put someone on a plan from the Supabase SQL Editor, for example `insert into public.account_plans (user_id, plan) values ('<user id>', 'family') on conflict (user_id) do update set plan = excluded.plan, updated_at = now();`. Delete the row to return them to Free.

Project-wide limits, stored in the `scam_check_limits` table:

| Limit | Default | Purpose |
| --- | --- | --- |
| `new_account_daily` | 5 | Checks per day for Free accounts created in the last 24 hours |
| `project_daily` | 300 | All checks across Proteva per day; caps provider spend |
| `new_accounts_project_daily` | 50 | Part of `project_daily` that new accounts may use, so a wave of fresh sign-ups cannot use up the day for existing families |

The app sidebar shows "Scam checks today" (checks left, plan, reset time) from the read-only `get_scam_check_usage` function, and refreshes after every check. "Get more checks" opens the plan list. Paid plans cannot be bought yet, so each paid plan has a "Notify me" button instead. It records the request in `plan_interest` (one row per account and plan, readable only by that account) and charges nothing. To see demand, run `select plan, count(*) from public.plan_interest group by plan;`. Connecting real billing (for example Stripe Checkout plus a webhook that writes `account_plans` with the service role) is the next step, and needs the company's own Stripe account.

Days reset at midnight UTC (4 or 5 pm Pacific). Attempts count even if the AI provider fails, so retrying cannot get around a limit. If the quota cannot be confirmed (for example, the migration is missing), the checker fails closed with "temporarily unavailable" and spends nothing. Browsers cannot read or change the limit or usage tables; owners edit `scam_check_limits` in the Supabase table editor, and changes apply to the next check.

`npm test` runs the actual migration in PGlite with Supabase-style default grants and synthetic accounts. It covers each limit, refunds, zero limits, day rollover, history pruning, blocked direct table access, and anonymous/anon rejection. Before release the migration was also run on a real PostgreSQL 16 server with 1,000 simultaneous claims from 40 accounts. Exactly the configured caps were allowed, there were no deadlocks, and the counters stayed consistent.

### Rollout (in this order)

Applied to Project Proteva on November 10, 2026 and verified (limits row present, counters closed to browsers, signed-out calls refused, signed-in claim allowed in a rolled-back test). Keep these steps for any new environment.

1. In Supabase, open Project Proteva, then SQL Editor. Paste all of `supabase/migrations/20261110180000_scam_check_quotas.sql` and run it. It should say "Success. No rows returned."
2. Still in the SQL Editor, run `select * from public.claim_scam_check();`. Because the editor is not signed in as a user, it should fail with "Sign in to check a message." That error means the function exists.
3. Only now deploy the app code. Deploying the code first makes every check fail closed until step 1 is done.
4. Sign in with a test account and run one check. Then, in the Table Editor, `scam_check_daily_totals` should show today's date with `checks` = 1.
5. Check Supabase's security advisor. A warning that `claim_scam_check` is a security-definer function callable by signed-in users is expected; that is how the server calls it with the user's session.

Limits do not replace launch protections. Turn on email confirmation and a sign-up CAPTCHA before a public launch, and keep a provider-side monthly spend limit in the Anthropic console. A determined attacker who prepares accounts a day ahead can still use up the daily project cap (a denial of service, not extra spending). If `limit_reason = 'project'` starts appearing, raise the cap or block the accounts involved.

## Link checks (Tier 0)

Every scam check also runs free, local link checks (`lib/links.js`, using `tldts` for domain parsing) before the paid AI step. No network requests are made, and nothing is stored. It finds up to 10 links or bare domains in the message and flags:

- **High:** look-alikes of commonly impersonated companies (`paypa1-secure.com`, `amaz0n-refunds.top`, `chase-alerts.net`), a company name in front of someone else's domain (`paypal.com.account-verify.xyz`), punycode or unusual characters, raw IP addresses, and `user@host` links that hide the destination.
- **Medium:** URL shorteners, endings often used by scam sites (such as `.xyz` and `.top`), very long layered addresses, and words like "login" or "verify" alongside another warning.
- **Low (informational):** links written with plain `http://`.

While a caregiver types, the same rules run in the browser (`assets/links-core.js`, with `tldts` copied to `/vendor` and loaded only when a message contains something that looks like a domain). Flagged links appear instantly with "Before you check: ... Don't open it." This uses no daily check and sends nothing anywhere. If the parser cannot load, the preview stays hidden and checking works as before. After a check, the app shows a "Links in this message" section with each domain, a plain-language reason, and which real site it imitates. Results are also returned at the daily limit, since they cost nothing. Findings are added to the AI's input as labeled context data (domains and fixed warning text only, never paths or query strings), which helps the verdict without trusting message content. Real company domains are allow-listed, so `paypal.com` or `secure.chase.com` are not flagged. The checks look at addresses only and cannot prove a site is safe; text inside photos is not link-checked. `tests/links.test.mjs` covers scam patterns, real-site non-flags, and email/file-name false positives.

## Database performance

`supabase/migrations/20261110200000_rls_and_index_performance.sql` addresses the Supabase performance advisor:

- The three ownership policies (`protected_people`, `activity`, `scam_checks`) keep their names, roles and conditions, but use `(select auth.uid())`, so Postgres evaluates it once per query instead of once per row.
- It adds indexes for account-scoped reads and foreign keys.

`tests/performance-migration.test.mjs` runs the migration against a model of the live policies and confirms that cross-account reads, inserts, updates and deletes are still blocked. The advisor's "multiple permissive UPDATE policies on scam_checks" notice is left as is: both policies use the same owner condition, and removing one is a separate, destructive change.
