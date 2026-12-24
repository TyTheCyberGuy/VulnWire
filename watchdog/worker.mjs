// External scheduler: checks collection execution, not vulnerability severity.
// No public request handler; no credential values in code or logs.
const ROOT = 'https://api.github.com/repos/TyTheCyberGuy/VulnWire/actions/workflows/collect.yml';
const STALE = 4 * 60 * 60 * 1000;
const COOLDOWN = 60 * 60 * 1000;
const MINUTE = 60 * 1000;

function timestamp(value, now) {
  const t = typeof value === 'string' ? Date.parse(value) : NaN;
  return Number.isFinite(t) && t <= now + 5 * MINUTE ? t : null;
}

export function decide(latestRuns, successfulRuns, now = Date.now()) {
  if (!Array.isArray(latestRuns) || !Array.isArray(successfulRuns) ||
      !latestRuns.length || !successfulRuns.length || !Number.isFinite(now))
    return { action: 'hold', reason: 'missing-run-history' };
  // Never dispatch while a run is queued, waiting, in progress, or unknown.
  if (latestRuns.some(run => !run || run.status !== 'completed' || typeof run.conclusion !== 'string' || !run.conclusion))
    return { action: 'hold', reason: 'collector-active-or-status-unknown' };
  const success = successfulRuns[0];
  if (!success || success.status !== 'completed' || success.conclusion !== 'success')
    return { action: 'hold', reason: 'invalid-success-history' };
  const reportedSuccess = timestamp(success.updated_at, now);
  const attempts = latestRuns.map(run => timestamp(run.updated_at, now));
  if (reportedSuccess === null || attempts.some(t => t === null))
    return { action: 'hold', reason: 'invalid-run-timestamps' };
  // The two API reads can lag one another. Honor the newest confirmed success.
  const completed = Math.max(reportedSuccess, ...latestRuns.filter(run => run.conclusion === 'success').map(run => timestamp(run.updated_at, now)));
  const ageMinutes = Math.max(0, Math.round((now - completed) / MINUTE));
  if (now - completed < STALE)
    return { action: 'hold', reason: 'recent-success', ageMinutes };
  if (now - Math.max(...attempts) < COOLDOWN)
    return { action: 'hold', reason: 'attempt-cooldown', ageMinutes };
  return { action: 'recover', reason: 'success-gap-at-least-four-hours', ageMinutes };
}

export async function check(env = {}, fetchFn = fetch, now = Date.now()) {
  const enabled = env.VULNWIRE_WATCHDOG_ENABLED === 'true';
  const token = env.VULNWIRE_ACTIONS_TOKEN;
  if (enabled && !token) return {action: 'hold', reason: 'missing-secret'};
  const headers = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'VulnWire-Independent-Watchdog',
    'X-GitHub-Api-Version': '2022-11-28',
    ...(token ? {Authorization: 'Bearer ' + token} : {})
  };
  async function getRuns(query) {
    const response = await fetchFn(ROOT + '/runs?' + query, {
      headers, redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(15000)
    });
    if (!response.ok) throw new Error('history unavailable');
    const data = await response.json();
    if (!Array.isArray(data.workflow_runs)) throw new Error('invalid history');
    return data.workflow_runs;
  }
  let decision;
  try {
    const latest = await getRuns('branch=main&per_page=20');
    const successes = await getRuns('branch=main&status=success&per_page=1');
    decision = decide(latest, successes, now);
  } catch {
    // A network outage or rate limit is not permission to dispatch blindly.
    return {action: 'hold', reason: 'history-unavailable'};
  }
  if (decision.action !== 'recover') return decision;
  if (!enabled) return {...decision, action: 'dry-run'};
  try {
    const response = await fetchFn(ROOT + '/dispatches', {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(15000),
      headers: {...headers, 'Content-Type':'application/json'},
      body: JSON.stringify({ref: 'main', inputs: {recovery: true}})
    });
    // Acceptance is NOT proof that the collector ran or published output.
    return {...decision, action: response.ok ? 'dispatch-accepted' : 'dispatch-rejected', httpStatus: response.status};
  } catch {
    // No inline retry: the request might already have reached GitHub.
    return {...decision, action: 'dispatch-unknown'};
  }
}

export default {
  async scheduled(_controller, env, _ctx) {
    const result = await check(env);
    console.log(JSON.stringify({service: 'vulnwire-watchdog', ...result}));
  }
};
