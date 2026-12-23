# Independent collector watchdog

Deploy this scheduled-only Worker on Cloudflare Workers (or schedule the exported
`check()` function on a trusted independent Node runner). It checks the existing
collector's GitHub Actions history every 30 minutes. It does not scan the internet
for vulnerabilities, process the full feed, or change the public threat policy.

- Dry-run by default; no credential needed to read public run history.
- At least four hours since the last successful collection before authorizing recovery.
- An active/unknown workflow status, unreadable history, invalid timestamps, or an
  attempt within 60 minutes blocks dispatch. A dispatch error is not retried inline.
- Only the existing collector on main is dispatched, with recovery=true so recovery
  does not force extra EPSS samples. Acceptance is not successful publication.
- The existing collector's concurrency group prevents overlapping jobs; a race between
  the history check and the dispatch can still queue redundant work. Use only one
  independent watchdog instance and monitor the next run.
- This detects missing successful collector executions, not individual source omissions,
  stale upstream advisories, notification delivery, or GitHub Pages availability.
  Consult the component freshness and source-health records for those checks.

## Cloudflare deployment (Free plan)

1. Import this repository in Workers & Pages, using the main branch, project name
   `vulnwire-watchdog`, root directory `watchdog`, deploy command
   `npx wrangler deploy`; leave build command blank. Review the Free plan limits.
2. Set build watch paths to `watchdog/**` (repository-relative), so data refresh
   commits cannot trigger repeated Worker deployments. Disable preview builds
   if unnecessary. Confirm cron `*/30 * * * *` and no public HTTP routes.
3. Check scheduled invocation logs while dry-run (read-only); confirm a valid
   history result and no dispatch. To run locally: `node --test worker.test.mjs`.
4. On GitHub create a short-expiry fine-grained personal access token restricted
   to this one repository, Actions read/write only (plus automatic Metadata read).
   This permission also permits other Actions mutations for the repository. Do not
   put the token in source control, a chat, logs, screenshots, or plaintext vars.
5. In the Worker's Settings > Variables and Secrets add `VULNWIRE_ACTIONS_TOKEN`
   as **Secret**. Add plaintext `VULNWIRE_WATCHDOG_ENABLED` = `true` only after
   inspecting the dry-run log and confirming the collector workflow input exists
   on main. Keep the token expiry/rotation date privately.
6. Inspect logs and the actual GitHub Actions run history; verify completed data
   publication after a genuine stale gap. Do not create a false stale condition or
   disable the primary schedule to test live.

Rollback: set VULNWIRE_WATCHDOG_ENABLED=false or remove the Cron Trigger; revoke
the token on GitHub if needed. The original collection workflow stays scheduled.
A budget/limit, revoked/expired token, Cloudflare outage, or GitHub outage can
prevent recovery; use the normal workflow_dispatch option manually if necessary.
