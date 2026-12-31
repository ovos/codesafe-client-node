/**
 * ovos/codesafe Node.js error client — zero dependencies, vendor this file.
 *
 *   import {init, captureException, captureMessage} from './codesafe-client.mjs';
 *   init({
 *     url: 'https://codesafe.example',  // codesafe instance base URL
 *     key: process.env.CODESAFE_KEY,     // project api_key (secret!)
 *     logLevel: 4,
 *     release: process.env.RELEASE,     // optional deploy label (git sha, version)
 *     environment: '',                  // deployment stage; defaults to NODE_ENV
 *     tags: ['shop', 'eu'],             // optional tags on every report (indexed, one filter each)
 *     entry: 'worker',                  // how this process is entered: web (default), worker, cli
 *     context: () => ({service: 'my-worker'}),
 *   });
 *
 * Every report names codesafe's three axes: runtime (node), entry (the
 * `entry` option — a report carrying a request is always web) and kind
 * (error; not_found for report404, security for reportRefusal). The legacy
 * `type` slot (node / 404 / security) rides beside them for codesafe instances that
 * have not updated yet.
 *
 * logLevel (4) is the least severe priority that is sent, in syslog's
 * numbers (0 the most severe, 7 the least): captureException() and
 * captureMessage() drop a report whose priority is a higher number before
 * anything leaves the process, so an INFO report (priority 6) needs
 * `logLevel: 6`. report404() and reportRefusal() do not ask it.
 *
 * Further options: instrumentFetch (true — tag failed fetch() calls with
 * the request and a stack captured at call time, so stack-less network
 * TypeErrors stay debuggable and group per endpoint), reportAborts
 * (true — a server has no navigation to cancel fetches, so an unhandled
 * AbortError is a real bug; set false to drop them), scrub (RegExp[]
 * applied to urls on top of the default sensitive-query-param redaction,
 * and by the Shield's kernel to a held request's question),
 * sourceContext (true — attach ±5 lines of source around the top stack
 * frame of every error in the chain, same contract as the PHP sender;
 * codesafe renders it in the detail panel and feeds it to AI explain),
 * sourceMaps (as sourceContext unless set — read the source map a build
 * wrote beside a compiled file, `x.js.map`, and report every frame it knows
 * at its source's file, line and column; the file a frame ran as travels as
 * `compiledFile`, and the lines around the throw site are the source's. No
 * map is fetched and none is looked for anywhere else; see sourceStack()),
 * handleUncaught / handleRejections (true — register the process-level
 * handlers below; set false when the host already has a crash reporter
 * whose exit would race this one), maxPerMinute (60 — rolling-window cap
 * on outgoing reports, so an error storm cannot flood the ingest
 * endpoint; excess reports are dropped), retryDelayMs (1000 — the wait
 * before the one retry of a report codesafe did not take; see deliver()).
 *
 * Reserved context keys — these keys of the `extra` argument (and of the
 * context() hook's result) are hoisted into the report's context, where
 * codesafe indexes them as searchable fields instead of burying them
 * in the extra blob: uri, method, status, ip, ua, sessionId, userId,
 * traceId, referer, request, host, route. For an HTTP server,
 * contextFromRequest(req) builds {method, uri, ip, ua, referer, traceId} from any
 * http.IncomingMessage-shaped request (urls scrubbed, ip the socket's peer —
 * x-forwarded-for is read only when that peer is one of init's
 * `trustedProxies`, walked right to left; see clientAddress() —
 * traceId parsed from a W3C traceparent
 * header — the browser client sends one on same-origin calls, so
 * frontend and backend errors of one request correlate in codesafe):
 *
 *   captureException(error, {...contextFromRequest(req), userId: user.id});
 *
 * report404(path, extra) reports a not-found request as a distinct access
 * event (kind not_found, INFO) rather than an error — for an HTTP server's 404
 * handler. It bypasses logLevel (a 404 is a kind, not a severity) and has its
 * own cap (max404PerMinute, 30) so a path scan cannot starve the error budget:
 *
 *   report404(req.url, contextFromRequest(req));
 *
 * observeRequest(info) feeds codesafe's traffic rollups (opt-in via
 * init's `rollups: true`, and the project's rollups_enabled switch in
 * codesafe — either off keeps it inert). Call it once per FINISHED response
 * with {status, method, route, authed}: counts accumulate in memory as
 * per-minute counters (requests, status, method, route, authed splits) and
 * each completed minute ships as ONE POST to /api/v1/ingest/rollup — never
 * a request per request. codesafe reads these as the DENOMINATOR under
 * its error and probe counts, so "379 requests matched no route" becomes a
 * rate. THE CLOSED-VOCABULARY RULE: `route` must be the ROUTE PATTERN the
 * router matched ('/users/:id'), never the request URI — pass null when
 * the router matched nothing, and a 404 status forces the same: both count
 * only `__unmatched`, which is exactly the scanner-probe signal. A route
 * that does not look like a pattern collapses to `__other` rather than
 * shipping anything request-derived into a counter name. `authed` is the
 * app's resolved-user answer (true/false); omit it when the request never
 * touched auth. Flushing rides the minute boundary plus an unref()ed
 * 30s interval, so an idle process still ships its last minute and the
 * timer never holds the process open:
 *
 *   observeRequest({status: ctx.status, method: ctx.method,
 *     route: ctx._matchedRoute ?? null, authed: ctx.state.user != null});
 *
 * announceRelease(release, options) tells codesafe a release shipped —
 * the deploy step (sender.md §7): POST /api/v1/ingest/release with the key;
 * resolves true when codesafe accepted it. Not rate-limited, one call
 * per deploy.
 *
 * The inventory (init's `inventory`, on unless false) reports the installed
 * npm packages — name and exact version from the lock file, dev dependencies
 * left out, never a path or an url — to codesafe's CVE sensor shortly after
 * init and then daily (sendInventory). The lock is the first of
 * package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, bun.lock and
 * node_modules/.package-lock.json beside the nearest package.json at or above
 * the working directory that names a package; `inventoryFile` names one
 * instead. Without any, the report carries the Node version alone, so
 * codesafe can still judge the runtime; without a package.json nothing is sent.
 * `service` names this deployable where the project's application is several
 * (an API beside an upload service): it rides with the list, so codesafe
 * keeps each one's list and no report replaces another's (serviceName()).
 *
 * reportRefusal(kind, message, extra, priority) reports a refusal or audit
 * line the app produced DELIBERATELY as a kind=security event: failed logins,
 * CSRF rejects, permission denials. It is stored at its kind's default
 * severity (a refusal INFO) unless `priority` (0-7) names a MORE severe one
 * for an event the app knows matters — codesafe never lowers a kind below
 * its default. The kind must come from the closed vocabulary (auth_failure,
 * auth_success, csrf_reject, permission_denied, rate_limited,
 * validation_refused, privileged_action, account_created, password_reset —
 * anything else is a silent no-op, codesafe refuses unknown kinds wholesale).
 * account_created is for a sign-up a person completed, password_reset for a
 * reset that went through, each with the account as userId: one alone is
 * nothing, codesafe alerts on many at once and on a sign-up from an address
 * it knows as an offender. Never for accounts an import or an administrator
 * creates. auth_success is for ONE
 * case: a login that succeeded after recent failures for the same account
 * or address — the credential-stuffing success. Never report every login;
 * that is volume and surveillance, not security.
 * The message is the human line and travels into
 * an indexed, displayed field: pass a login name through proseName() (an
 * e-mail address goes as typed, codesafe masks it with its domain kept;
 * any other name is masked here) and never include a credential. Placing the call is the
 * opt-in; codesafe gates by its per-project security_events switch,
 * never by a severity threshold. Its own rolling cap
 * (maxSecurityPerMinute, 60) keeps a credential-stuffing wave from turning
 * the reporter into the flood. auth_success counts against a cap of its own
 * (maxAuthSuccessPerMinute, 20), and account_created and password_reset
 * against one of theirs (maxAccountsPerMinute, 60), so the failed logins of such a wave cannot
 * spend the report of the login that succeeds after them; the Shield's
 * kinds count against maxShieldPerMinute (60), so a flood the Shield sees
 * cannot spend the budget the app's own refusals need:
 *
 *   reportRefusal('auth_failure',
 *     'login failed for ' + proseName(username), contextFromRequest(req));
 *
 * reportRefused(request, response, userId) reports a request the app refused
 * a signed-in user, an answer of 403, as a permission_denied event that names
 * the user; koaRefusals({user}) and expressRefusals({user}) call it for every
 * answer, `user` a function of ctx (Koa) or req (Express) that gives the
 * signed-in account's id. codesafe counts how many DIFFERENT requests one
 * account was refused within minutes and marks that account's issue: an
 * account trying what it may reach. A refusal of nobody signed in is not
 * reported: an address that asks without an account is a crawler or a
 * scanner. See reportRefused() for its bounds.
 *
 * Hooks uncaughtException and unhandledRejection; for uncaughtException
 * the report is awaited (1s cap) before the process exits non-zero.
 * flush(timeoutMs) resolves once every report already on the wire has
 * settled (or the cap passed): a host whose own crash reporter owns the exit
 * (handleUncaught: false) awaits it before process.exit — see flush().
 * Every report carries a process snapshot (node version, pid, uptime,
 * memory) under context.extra. Outgoing context is scrubbed of SECRETS
 * before the POST: secret-named fields and query params ([redacted]),
 * token-shaped path segments, credentials in a body — applied to extra,
 * request bags, urls and argv. Identities travel raw, because codesafe vaults
 * them: e-mail addresses and usernames in the uri, the referer, the message,
 * the extra bag, the argv and a failed fetch's url reach codesafe as sent,
 * codesafe masks them on arrival and keeps the original encrypted for an
 * audited reveal — a value masked here could never be revealed. Every failure
 * is swallowed — reporting must never break the host.
 */
import {createHash} from 'node:crypto';
import {hostname} from 'node:os';
import {existsSync} from 'node:fs';
import {readFile, stat} from 'node:fs/promises';
import {basename, dirname, isAbsolute, join, posix, relative, resolve, sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {BlockList, isIP} from 'node:net';

let config = null;
// process.on appends, so each handler below goes on exactly once — and only
// once it was actually asked for; once bound it stays bound
let uncaughtBound = false;
let rejectionsBound = false;

// Values of sensitive-looking query params -> [redacted]. Two groups, the same
// split the server backstop makes: names distinctive enough to match as a
// SUBSTRING (api_key, csrf_token), and generic ones that must be the WHOLE
// name — `code` is an OAuth authorization code and `sig`/`signature` are
// webhook signatures, but matched loosely they would also eat ?design=,
// ?assign= and ?barcode=. Server side: Scrubber::NAMES (substring) and
// Scrubber::QUERY_NAMES (exact); keep the two lists in step. `auth` only as a
// word of the name: ?author=5 is a user-enumeration probe codesafe must see.
// `email` is not on the list, as it is no secret: an address in a query
// reaches codesafe raw, which masks it and vaults the original (see scrub()).
const SCRUB_PARAMS = /([?&#](?:[^=&#]*(?:token|key|password|passwd|pwd|auth(?![a-z])|auth[_-]?code|session|secret|passphrase|credential|csrf|xsrf|(?<![a-z0-9])(?:mfa|totp|2fa)(?![a-z0-9])|backup[_-]?code|sessid)[^=&#]*|code|sig|signature|otp(?:[_-]?codes?)?|pin|hash)=)[^&#]*/gi;
// Token-shaped PATH segments -> [redacted]. Query params live in SCRUB_PARAMS,
// but single-use credentials travel in paths and are followed over GET:
// /reset-password/<jwt>, /invite/<token>, a magic link.
//
// The candidate is deliberately loose and the decision is in looksSecret(): a
// readable slug (/de/pre-und-onboarding/) is as long as a token, and redacting
// it would leave the URI column saying nothing. Kept identical to the browser
// client and the server-side backstop; the corpus that pins all three lives in
// the codesafe repo (project/application/tests/fixtures/looks-secret.json).
const SCRUB_PATH = /(\/)([A-Za-z0-9_.-]{20,})(?=[/?#]|$)/g;
// secret-named keys of extra/request bags -> [redacted]
// the credentials beside password and token too: a passphrase, a credential,
// the keys that name what they unlock, a second factor's one-time and backup
// codes, a CSRF value, a session id; the one-time code and a bare `auth` only
// as a word of the name (otpaper, author stay)
const SCRUB_KEYS = new RegExp('pass(word|wd)?|pwd|token|secret|authorization|cookie|api[-_]?key|jwt|bearer|signature'
	+ '|credential|(?:private|access|consumer|licen[cs]e|encryption|signing)[-_]?key|backup[-_]?codes?|auth[-_]?code|csrf|xsrf'
	+ '|sess(?:ion)?[-_]?id|(?<![a-z0-9])(?:otp|totp|mfa|2fa)(?:[-_]?codes?)?(?![a-z0-9])|(?<![a-z])auth(?![a-z])', 'i');
	
// maskName() keeps every MASK_GROUP-th character of a value and stars the
// rest, up to MASK_MAX characters; past the cut it states the real length
// instead ("[200]"). Mirrors MASK_GROUP in the browser client, the
// server-side backstop (Scrubber) and ovos/php-library — the four answers must
// agree, or one event means different things depending on which client sent it.
const MASK_GROUP = 4;
const MASK_MAX = 24;
// a mask that was cut: re-masking it would measure the mask (29 for a value of
// 200), so maskName() returns this form untouched. Brackets like [redacted] —
// and the php senders un-encode them again, so a cut mask stays readable in a
// scrubbed url
const MASKED_CUT = /^(?:.\*{3})+\[\d+\]$/;
// a value that is one e-mail address and nothing else: maskName() stars its
// local part and keeps the @ and the whole domain, as codesafe masks an address.
// The local part is anything without an @ or a space: a mask matches too and is
// masked onto itself, and a stray * before a real address buys no way past
const WHOLE_EMAIL = /^([^@\s]+)@([a-z0-9.-]+\.[a-z]{2,})$/i;

// extra/context() keys hoisted into the report's context — codesafe
// indexes these as searchable fields (see Row::make server-side)
const CONTEXT_KEYS = ['host', 'uri', 'method', 'status', 'ip', 'ua', 'sessionId', 'userId', 'traceId', 'referer', 'request', 'route'];

const DEFAULTS = {
	url: '',
	key: '',
	logLevel: 4,
	timeoutMs: 1000,
	// the wait before the one retry of a report codesafe did not take (deliver())
	retryDelayMs: 1000,
	release: '',
	// deployment stage — defaults to NODE_ENV at send time (production
	// included; codesafe badges only non-production values). Set '' at
	// init AND clear NODE_ENV to send nothing.
	environment: '',
	// tags on every report: an array of tokens
	// (['shop', 'eu']) or one string split on commas and whitespace — a
	// tenant, a region, a team; codesafe lowercases and validates them.
	// Per-report tags go into the extra bag as `tags`.
	tags: [],
	// codesafe's ENTRY axis for reports without a request of their own:
	// web (an HTTP server), worker (a queue consumer, a scheduler), cli (a
	// one-shot script). A report that carries a request is web regardless.
	entry: 'web',
	context: null,
	instrumentFetch: true,
	// unlike the browser (where navigation cancels fetches en masse),
	// a server has no such noise — an unhandled AbortError is a real bug,
	// and the registered listener would otherwise swallow it silently
	reportAborts: true,
	scrub: null,
	// node runs beside its sources, so unlike the browser client it can
	// read the failing lines directly (the PHP sender does the same)
	sourceContext: true,
	// the source map beside a compiled file (`x.js.map`) names each frame's
	// source position. null follows sourceContext: a host that keeps this
	// client from opening its files keeps it from opening their maps
	sourceMaps: null,
	// process-level handlers; disable when the host already has a crash
	// reporter — two handlers race, and the first exit truncates the
	// other's report
	handleUncaught: true,
	handleRejections: true,
	// cap on reports per rolling minute — an error storm in a hot path
	// (cascading failure, broken migration) must not flood codesafe's
	// ingest endpoint with one request per throw; excess is dropped
	maxPerMinute: 60,
	// separate, tighter rolling-minute cap for report404() access events, so a
	// path-scanning bot cannot consume the error-report budget above
	max404PerMinute: 30,
	// rolling-minute cap for reportRefusal() security events — a
	// credential-stuffing wave is thousands of auth_failures a minute, and
	// the reporter must not become the flood
	maxSecurityPerMinute: 60,
	// rolling-minute cap for reportRefusal('auth_success') — a budget of its
	// own: the failed logins of such a wave spend the cap above, and the
	// login that succeeds after them must still be reported
	maxAuthSuccessPerMinute: 20,
	// rolling-minute cap for reportRefusal('account_created') and
	// ('password_reset') — a budget of their own: a class signing up at once
	// must not spend the failed logins' cap, nor a guessing wave theirs
	maxAccountsPerMinute: 60,
	// rolling-minute cap for the Shield's own reports, every kind that starts
	// with shield_ (shield.mjs) — a budget of their own, so a request flood
	// tripping a rule cannot silence the app's own refusals above
	maxShieldPerMinute: 60,
	// per-minute traffic rollups (codesafe's denominator layer) — opt-in
	// here AND rollups_enabled on the project in codesafe; see observeRequest()
	rollups: false,
	// say which switches are on, shortly after init and then daily (sayHello) —
	// codesafe's PROJECTS list dims a feature it accepts but this app never sends
	hello: true,
	// the installed npm packages from package-lock.json, for codesafe's CVE
	// sensor (sendInventory); `inventoryFile` names the lock when it is not
	// beside the nearest package.json (npm, pnpm or bun, by its file name)
	inventory: true,
	inventoryFile: '',
	// this deployable's name where the project's application is several (an API
	// beside an upload service): sent with the package list, so codesafe keeps
	// each one's list and no report replaces another's (serviceName())
	service: '',
	// switches only the app knows, for the hello: {not_found, security,
	// shield_detect, shield_enforce, …: boolean} — a name left out is not said
	features: null,
	// (minute) => {field: count} — more counters for a minute's fragment, asked
	// once as it ships: the Shield's hits (shield.mjs Kernel#hits) as so:<rule>
	// / sb:<rule>, which ride as the shield_observe / shield_block sections, and
	// a vpatch's evidence se: / sm: / sa: / sp: / su:, as shield_entry /
	// shield_match / shield_authed / shield_spared / shield_unread (sp: the
	// requests its test let through with the fields it tests sent; sp:0 beside
	// se:0 says the kernel counts them; su: those it held only on what it could
	// not read whole)
	rollupExtra: null,
	// (version) => any — the Shield's nudge (shield.mjs Kernel#nudge): handed
	// the ruleset version a 2xx batch or rollup answer carries (`shield`), so a
	// rule switched off in codesafe is pulled at the kernel's next tick
	shieldNudge: null,
	// the reverse proxies / load balancers in front of this app, as addresses
	// or CIDRs ('10.0.0.0/8', '2001:db8::/32'). Empty (the default): a
	// request's ip is its socket's peer and no header can change it. Listed:
	// x-forwarded-for is read when the peer is one of them, right to left,
	// and the first hop that is not one of them is the visitor — the rule of
	// php-library's Ovos\Client::getIp (see clientAddress())
	trustedProxies: [],
	// from how many ms an event loop that stood still is reported, with the
	// requests that were open then (requestOpened(), stallCheck()); 500 at
	// least, 0 or false for no watch
	stallMs: 2000,
};

/**
 * The closed kind vocabulary for reportRefusal() — mirrors codesafe's
 * App::SECURITY_KINDS; it only ever grows in a deliberate two-sided change
 */
export const SECURITY_KINDS = ['auth_failure', 'auth_success', 'csrf_reject',
	'permission_denied', 'rate_limited', 'validation_refused',
	'privileged_action',
	// an account's own life: a sign-up a person completed, a password reset that went through
	'account_created', 'password_reset',
	// the Shield's own (shield.mjs): a request a rule matched and let through,
	// one it refused, and a rate rule past its limit
	'shield_observe', 'shield_block', 'shield_rate',
	// an armed request a witness saw land, and one the Shield would hold or held
	'shield_landed', 'shield_hold'];
	
/**
 * The deploy step (sender.md §7): tell codesafe a release shipped the
 * minute it does — the label defaults to init()'s release, `source` to this
 * client; options: at (epoch s / ms or ISO 8601), ref, source, environment
 * (init()'s, else NODE_ENV). Resolves true when codesafe accepted it
 * (202) — false, never a throw, when the client is unconfigured, no label is
 * known or codesafe is out of reach. Not rate-limited: one call per deploy.
 */
export async function announceRelease(release = '', options = {}) {
	if (!config) {
		return false;
	}
	const label = String(release || config.release || '').trim().slice(0, 64);
	if (!label) {
		return false;
	}
	const payload = {release: label, source: String(options.source || 'node-client').trim().slice(0, 32)};
	if (options.at !== undefined && options.at !== null && String(options.at).trim() !== '') {
		payload.at = typeof options.at === 'number' ? options.at : String(options.at).trim();
	}
	if (options.ref) {
		payload.ref = String(options.ref).trim().slice(0, 128);
	}
	const environment = options.environment ?? (config.environment || process.env.NODE_ENV || '');
	if (environment) {
		payload.environment = String(environment).slice(0, 64);
	}
	try {
		const response = await fetch(config.url + '/api/v1/ingest/release', {
			method: 'POST',
			headers: {
				'Content-Type': 'application/json',
				'X-Codesafe-Key': config.key,
				'X-Console-Key': config.key, // the name an instance older than the rename reads
			},
			body: JSON.stringify(payload),
			// never followed: a redirect would carry the key and the body to
			// whatever host the answer names (see ingest())
			redirect: 'manual',
			// a deploy step waits for the answer — longer than a report's bound
			signal: AbortSignal.timeout(Math.max(config.timeoutMs, 2000)),
		});
		return response?.status === 202;
	} catch {
		return false;
	}
}

/**
 * This client's name and version as codesafe's `client` word — dated, and
 * moved with every change that matters to codesafe, so PROJECTS shows which
 * copy a service runs (ovos-play vendors it)
 */
export const CLIENT = 'node-client/2026.12.30.3';

/** the hello's rhythm: shortly after init, then daily; a refused one an hour later */
const HELLO_FIRST_MS = 10000;
const HELLO_DAY_MS = 86400000;
const HELLO_RETRY_MS = 3600000;

/** the switch names codesafe's hello knows (Ingest\HelloPayload::FEATURES) */
const HELLO_FEATURES = ['errors', 'not_found', 'rollups', 'security', 'inventory', 'auto_update',
	'files', 'entry_watch', 'shield_detect', 'shield_enforce', 'js'];
	
let helloTimer = null;

/**
 * The hello (sender.md §7): which of this sender's switches are on, in
 * codesafe's words. The client
 * knows two of them itself — it always reports errors, and `rollups` is its
 * own option; 404s and security events are calls the app makes, and the
 * Shield is wired beside it (shield.mjs), so the app names those through
 * init's `features` when it knows them. A switch nobody names is left out,
 * and codesafe judges it by what arrives.
 */
export function helloPayload() {
	if (!config) {
		return null;
	}
	const named = Object.fromEntries(Object.entries(config.features ?? {})
		.filter(([name, on]) => HELLO_FEATURES.includes(name) && typeof on === 'boolean'));
		
	return {
		v: 1,
		client: CLIENT,
		platform: 'node',
		// the inventory is said on only when there is a lock or a package.json; the app's own word wins
		features: {
			errors: true,
			rollups: config.rollups === true,
			...(inventoryReadable() ? {inventory: true} : {}),
			...named,
		},
	};
}

/**
 * POST /api/v1/ingest/hello — the status codesafe answered, 0 when the
 * client is not initialised or codesafe is out of reach
 */
export async function sayHello() {
	const payload = helloPayload();
	if (!payload) {
		return 0;
	}
	try {
		const response = await fetch(config.url + '/api/v1/ingest/hello', {
			method: 'POST',
			headers: {'Content-Type': 'application/json', 'X-Codesafe-Key': config.key},
			body: JSON.stringify(payload),
			// a 3xx is answered as itself — not said, tried again in an hour
			redirect: 'manual',
			signal: AbortSignal.timeout(Math.max(config.timeoutMs, 2000)),
		});
		return response?.status ?? 0;
	} catch {
		return 0;
	}
}

/** the next hello, unref()ed like the rollup timer — it never holds a process open */
function scheduleHello(delay) {
	helloTimer = setTimeout(async () => {
		const status = await sayHello();
		// a codesafe without the endpoint (404) is asked again a day later, like a said one
		const said = (status >= 200 && status < 300) || status === 404;
		scheduleHello(said ? HELLO_DAY_MS : HELLO_RETRY_MS);
	}, delay);
	helloTimer.unref?.();
}

/** the inventory's rhythm: shortly after init, then daily; a failed one an hour later */
const INVENTORY_FIRST_MS = 15000;
const INVENTORY_DAY_MS = 86400000;
const INVENTORY_RETRY_MS = 3600000;
/** the contract's caps: items per report, body bytes, and the lock file read */
const INVENTORY_MAX_ITEMS = 1000;
const INVENTORY_MAX_BYTES = 256 * 1024;
/** the room a service's name takes in a body, which the post adds: ,"service":"" and 32 bytes */
const INVENTORY_SERVICE_BYTES = 45;
const INVENTORY_MAX_FILE = 32 * 1024 * 1024;
/** what the hand-written readers accept of a lock file: lines, and nesting of a pnpm lock */
const INVENTORY_MAX_LINES = 1000000;
const INVENTORY_MAX_DEPTH = 12;

// an old package may carry capitals (`JSONStream`): codesafe folds names to lowercase itself
const INVENTORY_PACKAGE = /^(@[A-Za-z0-9][A-Za-z0-9._-]*\/)?[A-Za-z0-9][A-Za-z0-9._-]*$/;
const INVENTORY_SLUG = /^[a-z0-9][a-z0-9._-]{0,99}$/;
const INVENTORY_VERSION = /^[0-9A-Za-z._-]{0,32}$/;

let inventoryTimer = null;
// the stamp (mtime and size) of the lock last accepted, and when; memory only
let inventorySent = {stamp: '', at: 0};

const inventoryIsMap = (value) => value !== null && typeof value === 'object' && Array.isArray(value) === false;

/**
 * One inventory item, or null when the name does not fit the contract — a name
 * is dropped, never repaired (a legacy name with capitals goes as it is, its
 * slug folded). A version
 * that does not fit (a git url, `file:`, a long prerelease) goes as ''.
 */
function inventoryItem(name, version) {
	if (typeof name !== 'string' || name.length > 128 || INVENTORY_PACKAGE.test(name) === false) {
		return null;
	}
	const slug = name.slice(name.lastIndexOf('/') + 1).toLowerCase();
	if (INVENTORY_SLUG.test(slug) === false) {
		return null;
	}
	
	return {
		type: 'package',
		slug,
		package: name,
		version: typeof version === 'string' && INVENTORY_VERSION.test(version) ? version : '',
	};
}

/** a lockfileVersion 1 `dependencies` tree, flattened; dev entries skipped, nested ones walked */
function inventoryWalkTree(tree, depth, found) {
	if (tree === null || typeof tree !== 'object' || depth > 64) {
		return;
	}
	for (const [name, entry] of Object.entries(tree)) {
		if (entry === null || typeof entry !== 'object' || entry.dev === true) {
			continue;
		}
		found.push({name, version: entry.version, depth, direct: depth === 1});
		inventoryWalkTree(entry.dependencies, depth + 1, found);
	}
}

/** the names of a manifest's production dependencies: dependencies and optionalDependencies */
function inventoryProdNames(manifest) {
	const names = new Set();
	if (inventoryIsMap(manifest)) {
		for (const field of ['dependencies', 'optionalDependencies']) {
			if (inventoryIsMap(manifest[field])) {
				Object.keys(manifest[field]).forEach((name) => names.add(name));
			}
		}
	}
	
	return names;
}

/**
 * The installed packages of an npm lock (v2/v3/hidden `packages`, else v1
 * `dependencies`) with their depth; null when it is neither. A `packages` map
 * without a root entry (npm's hidden lock) takes its direct set from
 * `fallbackRoots`, the names of package.json's dependencies.
 */
function inventoryFromNpmLock(lock, fallbackRoots = new Set()) {
	if (inventoryIsMap(lock) === false) {
		return null;
	}
	const found = [];
	if (inventoryIsMap(lock.packages)) {
		const wanted = inventoryIsMap(lock.packages['']) ? inventoryProdNames(lock.packages['']) : fallbackRoots;
		for (const [key, entry] of Object.entries(lock.packages)) {
			const at = key.lastIndexOf('node_modules/');
			// the root and workspace folders are not installed packages; a link is a symlink to a folder
			if (at === -1 || inventoryIsMap(entry) === false || entry.link === true || entry.dev === true) {
				continue;
			}
			// the key names the package; an entry's own `name` is an alias target
			const name = key.slice(at + 13);
			const depth = key.split('node_modules/').length - 1;
			found.push({name, version: entry.version, depth, direct: key.startsWith('node_modules/') && depth === 1 && wanted.has(name)});
		}
	} else if (inventoryIsMap(lock.dependencies)) {
		inventoryWalkTree(lock.dependencies, 1, found);
	} else {
		return null;
	}
	
	return found;
}

/**
 * Packages reachable from `roots` through `edges`, with their shortest
 * distance: a root is 1, what it needs 2. `nodes` maps a node's id to its
 * {name, version}; `edges` maps an id to the ids it needs. With `roots` null
 * (the lock does not say what the project asked for) every node counts as
 * production at depth 1 — never everything dropped.
 */
function inventoryReach(nodes, edges, roots) {
	const found = [];
	if (roots === null) {
		for (const node of nodes.values()) {
			found.push({name: node.name, version: node.version, depth: 1, direct: false});
		}
		
		return found;
	}
	const depth = new Map();
	let level = [];
	for (const id of roots) {
		if (nodes.has(id) && depth.has(id) === false) {
			depth.set(id, 1);
			level.push(id);
		}
	}
	const direct = new Set(level);
	for (let distance = 2; level.length > 0; distance++) {
		const next = [];
		for (const id of level) {
			for (const target of edges.get(id) ?? []) {
				if (nodes.has(target) && depth.has(target) === false) {
					depth.set(target, distance);
					next.push(target);
				}
			}
		}
		level = next;
	}
	for (const [id, distance] of depth) {
		const node = nodes.get(id);
		found.push({name: node.name, version: node.version, depth: distance, direct: direct.has(id)});
	}
	
	return found;
}

/** the value of a YAML scalar as written: quotes taken off, a trailing comment cut */
function inventoryYamlScalar(raw) {
	const text = String(raw ?? '').trim();
	if (text.length >= 2 && (text[0] === '\'' || text[0] === '"') && text.at(-1) === text[0]) {
		return text.slice(1, -1).replaceAll(text[0] + text[0], text[0]);
	}
	
	return '{["\''.includes(text[0] ?? '') ? text : text.replace(/\s+#.*$/, '');
}

/** one `key: value` line of a YAML block mapping: {key, rest}, or null when it is not one */
function inventoryYamlLine(text) {
	let key = '';
	let at = 0;
	if (text[0] === '\'' || text[0] === '"') {
		const quote = text[0];
		let i = 1;
		for (; i < text.length; i++) {
			const c = text[i];
			if (quote === '\'' && c === '\'') {
				if (text[i + 1] === '\'') {
					key += c;
					i++;
					continue;
				}
				break;
			}
			if (quote === '"' && c === '\\') {
				key += text[i + 1] ?? '';
				i++;
				continue;
			}
			if (quote === '"' && c === '"') {
				break;
			}
			key += c;
		}
		if (text[i + 1] !== ':' || (text.length > i + 2 && text[i + 2] !== ' ')) {
			return null;
		}
		at = i + 2;
	} else {
		const match = /:(?: |$)/.exec(text);
		if (match === null) {
			return null;
		}
		key = text.slice(0, match.index).trimEnd();
		at = match.index + 1;
	}
	
	return {key, rest: text.slice(at).trim()};
}

/**
 * A block-style YAML mapping read into nested null-prototype objects whose
 * leaves are the raw value text — only what a pnpm lock needs: two-space
 * blocks, quoted or plain keys, single-line flow values kept as text. Lists
 * and multi-line values are skipped, not read. Null for anything it does not
 * recognise (tabs, a line that is no key, too many lines or levels).
 */
function inventoryYaml(text) {
	const lines = text.split('\n');
	if (lines.length > INVENTORY_MAX_LINES) {
		return null;
	}
	const root = Object.create(null);
	const stack = [{indent: 0, parent: -1, obj: root}];
	// the indent of a block scalar's key: the deeper lines are its text
	let skip = -1;
	for (const raw of lines) {
		const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
		const trimmed = line.trimStart();
		if (trimmed === '' || trimmed[0] === '#') {
			continue;
		}
		const indent = line.length - trimmed.length;
		if (line.slice(0, indent).includes('\t')) {
			return null;
		}
		if (skip >= 0) {
			if (indent > skip) {
				continue;
			}
			skip = -1;
		}
		let top = stack.at(-1);
		// a key with no value opened a block: its first line sets the block's indent
		if (top.indent === null) {
			if (indent > top.parent) {
				top.indent = indent;
			} else {
				stack.pop();
				top = stack.at(-1);
			}
		}
		while (stack.length > 1 && top.indent > indent) {
			stack.pop();
			top = stack.at(-1);
		}
		// deeper than any block that was opened: the body of a list item or a folded value
		if (indent > top.indent || trimmed === '-' || trimmed.startsWith('- ')) {
			continue;
		}
		const entry = inventoryYamlLine(trimmed);
		if (entry === null || stack.length > INVENTORY_MAX_DEPTH) {
			return null;
		}
		if (entry.rest === '') {
			const child = Object.create(null);
			top.obj[entry.key] = child;
			stack.push({indent: null, parent: indent, obj: child});
		} else if (entry.rest[0] === '|' || entry.rest[0] === '>') {
			top.obj[entry.key] = '';
			skip = indent;
		} else {
			top.obj[entry.key] = entry.rest;
		}
	}
	
	return root;
}

/** a pnpm package key without its peer suffix and the old leading slash: `name@version` */
function inventoryPnpmId(key) {
	const bare = key.startsWith('/') ? key.slice(1) : key;
	const peers = bare.indexOf('(');
	
	return peers === -1 ? bare : bare.slice(0, peers);
}

/** the id a dependency `name: value` of a pnpm lock points at; null when it has no value (a link has no package of its own) */
function inventoryPnpmRef(name, raw) {
	const value = inventoryPnpmId(inventoryYamlScalar(raw));
	if (value === '') {
		return null;
	}
	if (/^\d/.test(value)) {
		return name + '@' + value;
	}
	// an npm alias: `string-width-cjs: string-width@4.2.3`
	const alias = /^(@?[^@\s/]+(?:\/[^@\s/]+)?)@(.+)$/.exec(value);
	
	return alias !== null && INVENTORY_PACKAGE.test(alias[1]) ? alias[1] + '@' + alias[2] : name + '@' + value;
}

/**
 * The keys of the importers a workspace member stands on: its own and,
 * transitively, the ones it links to (`link:../lib`). Every key when `member`
 * is null or names no importer — the lock then says nothing about this app.
 */
function inventoryPnpmImporters(importers, member) {
	if (member === null || importers.has(member) === false) {
		return [...importers.keys()];
	}
	const keys = new Set([member]);
	for (const key of keys) {
		for (const field of ['dependencies', 'optionalDependencies']) {
			const bag = importers.get(key)?.[field];
			if (inventoryIsMap(bag) === false) {
				continue;
			}
			for (const value of Object.values(bag)) {
				const version = inventoryYamlScalar(inventoryIsMap(value) ? value.version : value);
				const target = version.startsWith('link:') ? posix.normalize(posix.join(key, version.slice(5))) : '';
				if (importers.has(target)) {
					keys.add(target);
				}
			}
		}
	}
	
	return [...keys];
}

/**
 * The production packages of a pnpm lock (lockfileVersion 6 and 9; 5 is not
 * read): what the importers' dependencies and optionalDependencies reach
 * through the snapshots (9) or packages (6). `member` is the app's folder
 * relative to the lock's, when the lock sits above it: then only that
 * importer and the ones it links count. Null for a file that is no such lock.
 */
function inventoryFromPnpm(text, member = null) {
	const doc = inventoryYaml(text);
	if (doc === null || /^[6-9]\.\d+$/.test(inventoryYamlScalar(doc.lockfileVersion)) === false) {
		return null;
	}
	const graph = inventoryIsMap(doc.snapshots) ? doc.snapshots : doc.packages;
	const importers = new Map(inventoryIsMap(doc.importers) ? Object.entries(doc.importers)
		: (inventoryIsMap(doc.dependencies) || inventoryIsMap(doc.optionalDependencies) || inventoryIsMap(doc.devDependencies) ? [['.', doc]] : []));
	if (inventoryIsMap(graph) === false && importers.size === 0) {
		return null;
	}
	
	const nodes = new Map();
	const edges = new Map();
	for (const [key, entry] of Object.entries(inventoryIsMap(graph) ? graph : {})) {
		const id = inventoryPnpmId(key);
		const at = id.indexOf('@', 1);
		if (at < 1) {
			return null;
		}
		nodes.set(id, {name: id.slice(0, at), version: id.slice(at + 1)});
		const targets = edges.get(id) ?? [];
		for (const field of ['dependencies', 'optionalDependencies']) {
			if (inventoryIsMap(entry) && inventoryIsMap(entry[field])) {
				for (const [name, value] of Object.entries(entry[field])) {
					const ref = inventoryPnpmRef(name, value);
					if (ref !== null) {
						targets.push(ref);
					}
				}
			}
		}
		edges.set(id, targets);
	}
	
	// the production roots of the importers that count; none named: the lock does not say what is production
	let roots = null;
	if (importers.size > 0) {
		roots = [];
		for (const importer of inventoryPnpmImporters(importers, member).map((key) => importers.get(key))) {
			for (const field of ['dependencies', 'optionalDependencies']) {
				if (inventoryIsMap(importer[field]) === false) {
					continue;
				}
				for (const [name, value] of Object.entries(importer[field])) {
					const ref = inventoryPnpmRef(name, inventoryIsMap(value) ? value.version : value);
					if (ref !== null) {
						roots.push(ref);
					}
				}
			}
		}
	}
	
	return inventoryReach(nodes, edges, roots);
}

/** JSON with comments and trailing commas (bun.lock) parsed; null when it is neither */
function inventoryJsonc(text) {
	// source ranges to leave out: comments and the commas before a closing bracket
	const cuts = [];
	const length = text.length;
	let comma = -1;
	let i = 0;
	while (i < length) {
		const c = text[i];
		if (c === '"') {
			let j = i + 1;
			while (j < length && text[j] !== '"') {
				j += text[j] === '\\' ? 2 : 1;
			}
			comma = -1;
			i = j + 1;
		} else if (c === '/' && text[i + 1] === '/') {
			const end = text.indexOf('\n', i);
			cuts.push([i, end === -1 ? length : end]);
			i = end === -1 ? length : end;
		} else if (c === '/' && text[i + 1] === '*') {
			const end = text.indexOf('*/', i + 2);
			if (end === -1) {
				return null;
			}
			cuts.push([i, end + 2]);
			i = end + 2;
		} else {
			if (c === ',') {
				comma = i;
			} else if (c === '}' || c === ']') {
				if (comma !== -1) {
					cuts.push([comma, comma + 1]);
				}
				comma = -1;
			} else if (c !== ' ' && c !== '\n' && c !== '\t' && c !== '\r') {
				comma = -1;
			}
			i++;
		}
	}
	cuts.sort((a, b) => a[0] - b[0]);
	let out = '';
	let from = 0;
	for (const [start, end] of cuts) {
		out += text.slice(from, start);
		from = end;
	}
	try {
		return JSON.parse(out + text.slice(from));
	} catch {
		return null;
	}
}

/** the segments of a bun.lock package key: `@scope/name` is one, `parent/child` two */
function inventoryBunSegments(key) {
	const parts = key.split('/');
	const segments = [];
	for (let i = 0; i < parts.length; i++) {
		if (parts[i].startsWith('@') && i + 1 < parts.length) {
			segments.push(parts[i] + '/' + parts[i + 1]);
			i++;
		} else {
			segments.push(parts[i]);
		}
	}
	
	return segments;
}

/**
 * The production packages of a bun.lock: what the workspaces' dependencies and
 * optionalDependencies reach through the packages' own dependency maps. A
 * dependency is looked up under its parent's key first (`express/qs`), then
 * one level up, to the top. Null for a file that is no such lock.
 */
function inventoryFromBun(text, member = null) {
	const lock = inventoryJsonc(text);
	if (inventoryIsMap(lock) === false || inventoryIsMap(lock.packages) === false) {
		return null;
	}
	const nodes = new Map();
	const needs = new Map();
	for (const [key, entry] of Object.entries(lock.packages)) {
		if (Array.isArray(entry) === false || typeof entry[0] !== 'string') {
			return null;
		}
		const at = entry[0].indexOf('@', 1);
		if (at < 1) {
			return null;
		}
		const version = entry[0].slice(at + 1);
		// the project's own packages are not software to judge
		if (version.startsWith('workspace:')) {
			continue;
		}
		nodes.set(key, {name: entry[0].slice(0, at), version});
		needs.set(key, [...inventoryProdNames(entry[2])]);
	}
	const resolve = (name, from) => {
		const segments = from === '' ? [] : inventoryBunSegments(from);
		for (let n = segments.length; n >= 0; n--) {
			const candidate = [...segments.slice(0, n), name].join('/');
			if (nodes.has(candidate)) {
				return candidate;
			}
		}
		
		return null;
	};
	const edges = new Map();
	for (const [key, names] of needs) {
		edges.set(key, names.map((name) => resolve(name, key)).filter((id) => id !== null));
	}
	
	let roots = null;
	if (inventoryIsMap(lock.workspaces)) {
		roots = [];
		// the member's workspace and the ones it names with `workspace:`; every workspace when it is not one
		const keys = new Set(member !== null && Object.hasOwn(lock.workspaces, member) ? [member] : Object.keys(lock.workspaces));
		for (const key of keys) {
			const workspace = lock.workspaces[key];
			for (const name of inventoryProdNames(workspace)) {
				const id = resolve(name, '');
				if (id !== null) {
					roots.push(id);
				}
			}
			for (const field of ['dependencies', 'optionalDependencies']) {
				for (const [name, range] of Object.entries(inventoryIsMap(workspace?.[field]) ? workspace[field] : {})) {
					const linked = typeof range === 'string' && range.startsWith('workspace:')
						? Object.keys(lock.workspaces).find((other) => lock.workspaces[other]?.name === name) : undefined;
					if (linked !== undefined) {
						keys.add(linked);
					}
				}
			}
		}
	}
	
	return inventoryReach(nodes, edges, roots);
}

/**
 * The report for a list of found packages: {platform: npm, node, items:
 * [{type: package, slug, package, version}]}. A package at several versions is
 * one item per version, the shallowest first. Over the caps the project's own
 * dependencies go first, then the rest by depth, then name.
 */
function inventoryBuild(found, nodeVersion) {
	const items = [];
	const seen = new Set();
	const ranked = found.sort((a, b) => (Number(b.direct) - Number(a.direct))
		|| (a.depth - b.depth)
		|| (a.name < b.name ? -1 : (a.name > b.name ? 1 : 0)));
	for (const candidate of ranked) {
		const item = inventoryItem(candidate.name, candidate.version);
		const pair = item === null ? '' : item.package + '\0' + item.version;
		if (item === null || seen.has(pair)) {
			continue;
		}
		seen.add(pair);
		items.push(item);
	}
	
	// keep items while the encoded body fits: the empty shell, a service's name, each item, the commas between
	let bytes = Buffer.byteLength(JSON.stringify({platform: 'npm', node: nodeVersion, items: []})) - 1 + INVENTORY_SERVICE_BYTES;
	const kept = [];
	for (const item of items.slice(0, INVENTORY_MAX_ITEMS)) {
		bytes += Buffer.byteLength(JSON.stringify(item)) + (kept.length > 0 ? 1 : 0);
		if (bytes + 1 > INVENTORY_MAX_BYTES) {
			break;
		}
		kept.push(item);
	}
	
	return {platform: 'npm', node: nodeVersion, items: kept};
}

/**
 * codesafe's inventory report for a parsed package-lock.json (docs/api.v1.md,
 * Inventory). Dev dependencies, links and names that do not fit are left out.
 * A lock without packages gives the report with no items; null when `lock`
 * is not a lock at all.
 */
export function inventoryPayload(lock, nodeVersion = process.versions.node) {
	const found = inventoryFromNpmLock(lock);
	
	return found === null ? null : inventoryBuild(found, nodeVersion);
}

/** the directory of the nearest package.json at or above `start`, null when there is none */
function inventoryPackageDir(start) {
	let dir = resolve(start);
	for (;;) {
		if (existsSync(join(dir, 'package.json'))) {
			return dir;
		}
		const parent = dirname(dir);
		if (parent === dir) {
			return null;
		}
		dir = parent;
	}
}

/**
 * The lock file: `file` when given, else the package-lock.json in the
 * directory of the nearest package.json at or above `start`. Null when there
 * is no package.json above. Whether the lock exists is the caller's question.
 */
export function inventoryLockPath(start = process.cwd(), file = '') {
	if (file) {
		return resolve(String(file));
	}
	const dir = inventoryPackageDir(start);
	
	return dir === null ? null : join(dir, 'package-lock.json');
}

/** the lock files of one folder, in the order they are tried */
const INVENTORY_LOCK_FILES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'node_modules/.pnpm/lock.yaml',
	'bun.lock', 'node_modules/.package-lock.json'];
/** how far above the app's folder a workspace root's lock is looked for */
const INVENTORY_LEVELS = 6;

/**
 * Where the locks are: the folder of the nearest package.json, else the
 * closest folder above it (up to six levels) that has any lock file — a
 * workspace member's lock sits at the workspace root. {dir: the folder
 * searched, app: the app's folder, paths: its lock files in order}; just
 * `file` when given; null without a package.json and without a file.
 */
function inventoryFind(start, file) {
	if (file) {
		const path = resolve(String(file));
		
		return {dir: dirname(path), app: null, paths: [path]};
	}
	const app = inventoryPackageDir(start);
	if (app === null) {
		return null;
	}
	const filesOf = (dir) => INVENTORY_LOCK_FILES.map((name) => join(dir, ...name.split('/')));
	let dir = app;
	for (let up = 0; up <= INVENTORY_LEVELS; up++) {
		if (filesOf(dir).some((path) => existsSync(path))) {
			return {dir, app, paths: filesOf(dir)};
		}
		const parent = dirname(dir);
		if (parent === dir) {
			break;
		}
		dir = parent;
	}
	
	return {dir: app, app, paths: filesOf(app)};
}

/**
 * The files to read, in order: package-lock.json, npm-shrinkwrap.json,
 * pnpm-lock.yaml, node_modules/.pnpm/lock.yaml, bun.lock and
 * node_modules/.package-lock.json — in the nearest folder from the app's own
 * up that has any (see inventoryFind) — or only `file` when given. Empty when
 * there is neither a package.json nor a file: not a Node app codesafe can speak for.
 */
export function inventorySourcePaths(start = process.cwd(), file = '') {
	return inventoryFind(start, file)?.paths ?? [];
}

/** a file's text; null when it is missing or past the size cap */
async function inventoryReadText(path) {
	try {
		if ((await stat(path)).size > INVENTORY_MAX_FILE) {
			return null;
		}
		
		return await readFile(path, 'utf8');
	} catch {
		return null;
	}
}

/** the names package.json beside a lock asks for, empty when it cannot be read */
async function inventoryManifestNames(lockPath) {
	const hidden = basename(dirname(lockPath)) === 'node_modules';
	const text = await inventoryReadText(join(hidden ? dirname(dirname(lockPath)) : dirname(lockPath), 'package.json'));
	try {
		return inventoryProdNames(text === null ? null : JSON.parse(text));
	} catch {
		return new Set();
	}
}

/**
 * The report for the lock at `path`, read by its file name (pnpm-lock.yaml,
 * bun.lock, else an npm lock); null when the file is missing, too large or no
 * such lock — never a throw. A lock without production packages gives the
 * report with no items.
 */
export async function inventoryPayloadFromFile(path, nodeVersion = process.versions.node, member = null) {
	try {
		const text = await inventoryReadText(path);
		if (text === null) {
			return null;
		}
		const name = basename(path).toLowerCase();
		let found = null;
		if (name === 'pnpm-lock.yaml' || name.endsWith('.yaml') || name.endsWith('.yml')) {
			found = inventoryFromPnpm(text, member);
		} else if (name === 'bun.lock') {
			found = inventoryFromBun(text, member);
		} else {
			const lock = JSON.parse(text);
			// a packages map without a root entry (npm's hidden lock) takes its direct set from package.json
			found = inventoryFromNpmLock(lock, inventoryIsMap(lock?.packages) && inventoryIsMap(lock.packages['']) === false
				? await inventoryManifestNames(path) : new Set());
		}
		
		return found === null ? null : inventoryBuild(found, nodeVersion);
	} catch {
		return null;
	}
}

/** a lock's change stamp (mtime and size), '' when it cannot be statted */
async function inventoryStamp(path) {
	try {
		const {mtimeMs, size} = await stat(path);
		
		return mtimeMs + ':' + size;
	} catch {
		return '';
	}
}

/**
 * What to report and the stamp that tells a changed lock: the first source
 * that yields packages wins; none does, the report of the runtime alone, so
 * codesafe can still judge the Node version. Null when there is nothing to
 * say: neither a package.json nor an inventoryFile.
 */
export async function inventoryReport(start = process.cwd(), file = '', nodeVersion = process.versions.node) {
	const found = inventoryFind(start, file);
	if (found === null) {
		return null;
	}
	// a lock above the app is a workspace's: the app's folder in it, '/'-separated; its own lock is read whole
	const member = found.app === null || found.dir === found.app ? null : relative(found.dir, found.app).split(sep).join('/');
	for (const path of found.paths) {
		const stamp = await inventoryStamp(path);
		const payload = stamp === '' ? null : await inventoryPayloadFromFile(path, nodeVersion, member);
		if (payload !== null && payload.items.length > 0) {
			return {payload, stamp};
		}
	}
	
	return {payload: {platform: 'npm', node: nodeVersion, items: []}, stamp: 'runtime'};
}

/** whether the feature is on and there is something to read: a source file or a package.json */
function inventoryReadable() {
	if (!config || config.inventory === false) {
		return false;
	}
	const paths = inventorySourcePaths(process.cwd(), config.inventoryFile);
	if (paths.length === 0) {
		return false;
	}
	
	return config.inventoryFile ? existsSync(paths[0]) || inventoryPackageDir(process.cwd()) !== null : true;
}

/** whether a lock with this stamp is to be sent: it changed, or a day has passed since the last send */
export function inventoryDue(stamp, now = Date.now()) {
	return stamp !== inventorySent.stamp || now - inventorySent.at >= INVENTORY_DAY_MS;
}

/**
 * The wait after an answer: accepted (202), a project whose CVE switch is off
 * (403), a codesafe without the door (404, 405) and a body too large (413)
 * wait a day; anything else, 0 (unreachable) included, an hour.
 */
export function inventoryDelay(status) {
	return [202, 403, 404, 405, 413].includes(status) ? INVENTORY_DAY_MS : INVENTORY_RETRY_MS;
}

/**
 * init's `service` as codesafe takes it: lower-case letters, digits, - and _,
 * 32 at most, anything else in it a dash; '' when none is named
 */
export function serviceName(value = config?.service) {
	return typeof value === 'string' ? value.trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '-').slice(0, 32) : '';
}

/** posts a report; the status codesafe answered, 0 when it is out of reach */
async function inventoryPost(report) {
	if (!config) {
		return 0;
	}
	const {url, key, timeoutMs} = config;
	const service = serviceName();
	try {
		const response = await fetch(url + '/api/v1/ingest/inventory', {
			method: 'POST',
			headers: {'Content-Type': 'application/json', 'X-Codesafe-Key': key},
			// a deployable that names itself says so with its list
			body: JSON.stringify(service === '' ? report.payload : {...report.payload, service}),
			// a 3xx is answered as itself: the key and the body never follow it
			redirect: 'manual',
			signal: AbortSignal.timeout(Math.max(timeoutMs, 2000)),
		});
		const status = response?.status ?? 0;
		if (status === 202) {
			inventorySent = {stamp: report.stamp, at: Date.now()};
		}
		
		return status;
	} catch {
		return 0;
	}
}

/**
 * POST /api/v1/ingest/inventory — the status codesafe answered, 0 when the
 * client is not initialised, the feature is off, there is nothing to report
 * (no package.json and no inventoryFile) or codesafe is out of reach. A 202 is
 * remembered, so the daily run can tell an unchanged lock.
 */
export async function sendInventory() {
	if (!config || config.inventory === false) {
		return 0;
	}
	const report = await inventoryReport(process.cwd(), config.inventoryFile);
	
	return report === null ? 0 : inventoryPost(report);
}

/** one scheduled run: the wait until the next, after sending when the report is due */
async function inventoryRun() {
	if (!config || config.inventory === false) {
		return INVENTORY_DAY_MS;
	}
	const report = await inventoryReport(process.cwd(), config.inventoryFile);
	if (report === null || inventoryDue(report.stamp) === false) {
		return INVENTORY_DAY_MS;
	}
	
	return inventoryDelay(await inventoryPost(report));
}

/** the next inventory run, unref()ed like the hello's timer */
function scheduleInventory(delay) {
	inventoryTimer = setTimeout(async () => {
		let next = INVENTORY_RETRY_MS;
		try {
			next = await inventoryRun();
		} catch {
			// a failed run is tried again in an hour
		}
		scheduleInventory(next);
	}, delay);
	inventoryTimer.unref?.();
}

/**
 * The patterns the app gave as `scrub`, as the Shield's kernel reads them
 * when it writes a question about a held request (shield.mjs Kernel's `own`):
 * every match goes from the question's uri and marked values, as from a
 * report's url. Read at each question, so a later init() counts
 */
export function ownPatterns() {
	return {texts: config?.scrub ?? []};
}

// where the kernel beside this file finds them without the app's wiring
globalThis[Symbol.for('ovos.codesafe.own')] = ownPatterns;

/** configures the client; without a url and a key it stays off and every call is a no-op */
export function init(options) {
	config = {...DEFAULTS, ...options};
	config.url = String(config.url || '').replace(/\/+$/, '');
	if (!config.url || !config.key) {
		config = null;
		return;
	}
	
	if (config.instrumentFetch) {
		instrumentFetch();
	}
	
	// Once per handler: process.on appends, so a second init() (a re-config, or
	// two modules both wiring the client up) would report every uncaughtException
	// twice, and the first handler's process.exit(1) would cut the second report
	// mid-POST. Per handler rather than per init(), so a first init() without one
	// does not burn the flag for a later init() that turns it on. The browser
	// client guards its own instrumentation the same way.
	if (config.handleUncaught && !uncaughtBound) {
		uncaughtBound = true;
		process.on('uncaughtException', async (error) => {
			try {
				console.error(error);
				// the process ends here: a failure whatever threw, so not captureException(), which takes some to INFO
				await reportException(error, {}, 2);
				// whatever else is still on the wire (a rejection reported a
				// moment ago) gets the same cap before the exit cuts it
				await flush(config?.timeoutMs ?? 1000);
			} finally {
				process.exit(1);
			}
		});
	}
	
	if (config.handleRejections && !rejectionsBound) {
		rejectionsBound = true;
		process.on('unhandledRejection', (reason) => {
			// aborted fetches are deliberate cancellations, not errors
			if (!config?.reportAborts && reason?.name === 'AbortError') {
				return;
			}
			captureException(
				reason instanceof Error ? reason : new Error(describeReason(reason)), {}, 3);
		});
	}
	
	// once, like the handlers above: a re-init must not stack a second timer.
	// unref()ed so the flush loop never holds a draining process open — the
	// current partial minute is deliberately lost on exit (bounded, unbiased),
	// same as every other sender loses its in-flight minute on a restart.
	if (config.rollups && rollupTimer === null) {
		rollupTimer = setInterval(flushRollups, 30000);
		rollupTimer.unref?.();
	}
	
	// once, like the rollup timer; a re-init's switches go out with the next one
	if (config.hello && helloTimer === null) {
		scheduleHello(HELLO_FIRST_MS);
	}
	
	// the same: one timer; a re-init that switches it off stops it
	if (config.inventory === false) {
		clearTimeout(inventoryTimer);
		inventoryTimer = null;
	} else if (inventoryTimer === null) {
		scheduleInventory(INVENTORY_FIRST_MS);
	}
}

/**
 * codesafe's ENTRY axis for one report: a report that names a request
 * (contextFromRequest, a tagged fetch) came in over the web whatever the
 * process is; anything else is what the process declared itself to be.
 */
function entryOf(extra) {
	if (extra && (extra.request || extra.uri || extra.method)) {
		return 'web';
	}
	return ENTRIES.includes(config.entry) ? config.entry : 'web';
}

const ENTRIES = ['web', 'worker', 'cli'];

/** INFO, syslog's 6: codesafe opens no issue for it */
const PRIORITY_INFO = 6;

/**
 * Report a thrown error with its cause chain, each with the file and line it
 * was thrown at. An error a body reader threw because the caller ended its
 * request amid the body (`type` request.aborted, as raw-body names it) is no
 * failure of the service: it is INFO at most, whatever `priority` says, so
 * the default logLevel leaves it out. One that nobody catches and that ends
 * the process is reported as any crash
 */
export async function captureException(error, extra = {}, priority = 3) {
	if (error?.type === 'request.aborted') {
		priority = Math.max(priority, PRIORITY_INFO);
	}
	
	await reportException(error, extra, priority);
}

/** captureException() at the priority given, whatever the error is */
async function reportException(error, extra, priority) {
	// the budget BEFORE the work: past it, a storm of throws must not pay a
	// file read per frame for a report that is dropped anyway
	if (!config || priority > config.logLevel || !allowSend()) {
		return;
	}
	
	// __ovosConsoleRequest: what a copy of this client from before the rename,
	// loaded beside this one, tagged the error with
	const request = error?.__ovosCodesafeRequest ?? error?.__ovosConsoleRequest;
	
	const events = [];
	// what each event's files are asked behind the first await (located())
	const sites = [];
	// the error and its cause chain, at most ten deep; the first is the thrown one
	let current = error;
	let previous = false;
	while (current instanceof Error && events.length < 10) {
		const frame = throwSite(current);
		// a rejected fetch has no useful stack — the failing endpoint is
		// the grouping key, one issue per endpoint instead of one bucket
		const endpoint = previous === false && request ? urlPath(request.url) : null;
		events.push({
			message: current.message,
			className: current.name || 'Error',
			file: endpoint ?? frame?.file ?? '',
			line: endpoint === null ? frame?.line ?? 0 : 0,
			backtrace: current.stack ?? '',
			previous,
		});
		sites.push({stack: current.stack, header: stackHeader(current), frame, named: endpoint === null});
		previous = true;
		current = current.cause;
	}
	
	if (request) {
		extra = {...extra, request};
	}
	
	const payload = {
		v: 1,
		runtime: 'node',
		entry: entryOf(extra),
		kind: 'error',
		type: 'node',
		priority,
		timestamp: new Date().toISOString(),
		message: error instanceof Error ? error.message : String(error),
		events,
		context: buildContext(extra),
	};
	
	// Everything the caller's turn has to say is read above. What the files on
	// disk add is read without blocking it, inside the promise flush() waits
	// for, and for MAP_WAIT_MS at most: a slow disk costs a report its source
	// positions and lines, never the report nor a crash's exit
	await track((async () => {
		try {
			const found = await within(located(sites), MAP_WAIT_MS);
			events.forEach((event, index) => Object.assign(event, found?.[index]));
		} catch {
			// the report goes as it was read
		}
		// not rate-limited again: allowSend() was asked above
		await deliver([payload], false);
	})());
}

export async function captureMessage(message, priority = 5, extra = {}) {
	if (!config || priority > config.logLevel) {
		return;
	}
	
	await send({
		v: 1,
		runtime: 'node',
		entry: entryOf(extra),
		kind: 'error',
		type: 'node',
		priority,
		timestamp: new Date().toISOString(),
		message: String(message),
		events: [],
		context: buildContext(extra),
	});
}

/**
 * Report a not-found (404) request as a distinct access event (type '404',
 * INFO priority) rather than an error. codesafe groups these apart from
 * real errors, never turns them into issues, and its per-project report_404
 * switch decides acceptance. Bypasses logLevel (a 404 is a kind, not a
 * severity) and uses its own rolling-minute cap (max404PerMinute) so a path
 * scan cannot starve the error-report budget. Pass contextFromRequest(req) as
 * extra to carry the ip/ua/referer/traceId; the query string is dropped from
 * the message so distinct probes stay distinct while one hammered path folds.
 */
export async function report404(path, extra = {}) {
	if (!config || !allow404()) {
		return;
	}
	
	await send({
		v: 1,
		runtime: 'node',
		// a not-found is a request by definition
		entry: 'web',
		kind: 'not_found',
		type: '404',
		priority: 6,
		timestamp: new Date().toISOString(),
		message: '404 Not Found: ' + scrub(urlPath(path), 512),
		events: [],
		context: buildContext(extra),
	}, false);
}

/**
 * Report a refusal or audit line as a type='security' event — gated by the
 * codesafe's per-project security_events switch, never by a severity
 * threshold. The KIND travels as the event's className, what codesafe
 * indexes, filters and fingerprints by; the message is the human line,
 * falling back to the kind so a call without one still names its event.
 * `priority` is the app's word on how much this one matters: omitted,
 * codesafe stores the kind's default (a refusal INFO); a MORE severe value
 * (0-7) is stored as given, a less severe one is ignored. Bypasses logLevel
 * (a refusal is a kind, not a severity) and rides its kind's rolling-minute cap
 * (allowKind()). An unknown
 * kind is a silent no-op — codesafe refuses those wholesale, and a typo
 * must not invent a category. The Shield's kinds handed over in one turn
 * of the event loop go in one POST (sendTogether()): shield.mjs's
 * middlewares hand a request's reports over at once, with its `status`
 * and `traceId`, which the context keys carry.
 */
export async function reportRefusal(kind, message = '', extra = {}, priority = null) {
	// the Shield's kinds ride a budget of their own: an attacker tripping a
	// rule a thousand times a minute must not spend the one the app's own
	// auth_failure / csrf_reject events need (the rollup hits count every match).
	// auth_success rides one too, which the failed logins before it cannot spend
	if (!config || !SECURITY_KINDS.includes(kind) || !allowKind(kind)) {
		return;
	}
	
	// the line goes as written: codesafe masks the addresses in a message on
	// arrival and vaults the originals for a reveal; masking one here would
	// lose it for good. A username the app chose to mask (maskName) stays masked
	message = String(message === '' ? kind : message);
	
	// the Shield's line and its `matched` fragment are the REQUEST's text, not
	// the app's: an equals rule's fragment is the whole uri with its query, a
	// body rule's a piece of the body, and the decoded path rides the message.
	// Their secrets go (identities stay raw, as everywhere — codesafe vaults
	// them); the PHP kernel leaves the same to its sender
	if (SHIELD_KINDS.includes(kind)) {
		message = scrubSecrets(message, 512);
		if (extra && typeof extra === 'object' && typeof extra.matched === 'string') {
			extra = {...extra, matched: scrubSecrets(extra.matched, 2000)};
		}
	}
	// the cap after the scrubbing, never before: a secret cut in half at 512
	// no longer looks like one
	message = message.slice(0, 512);
	
	const payload = {
		v: 1,
		runtime: 'node',
		entry: entryOf(extra),
		kind: 'security',
		type: 'security',
		// the kind's default when the app names none: nothing to send
		...(Number.isInteger(priority) ? {priority: Math.min(7, Math.max(0, priority))} : {}),
		timestamp: new Date().toISOString(),
		message,
		events: [{
			message,
			className: kind,
			file: '',
			line: 0,
			backtrace: '',
			previous: false,
		}],
		context: buildContext(extra),
	};
	// the Shield's reports handed over together (one request's, shield.mjs) go in one POST
	await (SHIELD_KINDS.includes(kind) ? sendTogether(payload) : send(payload, false));
}

/** the refusals reportRefused() hands over a minute: a third of the app's own security budget, which failed sign-ins need */
export const REFUSED_PER_MINUTE = 20;
/** how long the same request refused the same user is not reported again, in ms */
export const REFUSED_AGAIN_MS = 60000;
/** the refusals remembered for that: past them the oldest goes */
const REFUSED_KEPT = 1000;

let refusedTimes = [];
const refusedSeen = new Map();

/**
 * Report a request the app refused a signed-in user as a permission_denied
 * event that names the user (context.userId): codesafe counts how many
 * different requests one account was refused within minutes and marks that
 * account's issue. Reported only for an answer of 403 and a user the app
 * names, and never for the Shield's own refusal, which the Shield reports.
 * The same request refused the same user again within REFUSED_AGAIN_MS is
 * not reported twice, as a count of different requests gains nothing by it,
 * and at most REFUSED_PER_MINUTE go out a minute. `userId` is the app's id of
 * the account, the one its other reports name. `url` is the request as it
 * came, where a router changed request.url since. The report carries
 * `extra.refused`, a short hash of the method and the path as they came:
 * the path is sent with its token-like ids blanked (scrub()), so two
 * documents named by such an id are told apart by the hash alone. Returns
 * whether a report was handed over. Never throws.
 */
export function reportRefused(request, response, userId, {url = null, route = undefined} = {}) {
	try {
		const user = userId === null || userId === undefined ? '' : String(userId).slice(0, 64);
		if (!config || user === '' || Number(response?.statusCode) !== 403
			|| response?.getHeader?.('x-shield-rule') !== undefined) {
			return false;
		}
		const method = String(request?.method ?? '').toUpperCase();
		const asked = String(url ?? request?.originalUrl ?? request?.url ?? '');
		const path = asked.split(/[?#]/)[0];
		if (path === '') {
			return false;
		}
		const now = Date.now();
		const key = user + ' ' + method + ' ' + path;
		const last = refusedSeen.get(key);
		if (last !== undefined && now - last < REFUSED_AGAIN_MS) {
			return false;
		}
		while (refusedTimes.length > 0 && now - refusedTimes[0] > 60000) {
			refusedTimes.shift();
		}
		if (refusedTimes.length >= REFUSED_PER_MINUTE) {
			return false;
		}
		refusedTimes.push(now);
		// set anew, so the keys stay in the order of their last refusal and the first is the oldest
		refusedSeen.delete(key);
		refusedSeen.set(key, now);
		if (refusedSeen.size > REFUSED_KEPT) {
			refusedSeen.delete(refusedSeen.keys().next().value);
		}
		const refused = createHash('sha256').update(method + ' ' + path).digest('hex').slice(0, 12);
		reportRefusal('permission_denied', '403 Forbidden: ' + method + ' ' + scrub(path, 256), {
			...contextFromRequest(request, response, route),
			uri: scrub(asked, 2000),
			userId: user,
			refused,
		}).catch(() => {});
		
		return true;
	} catch {
		return false;
	}
}

/** a host's own word on who is signed in: the account's id, '' where it names nobody or throws */
const refusedUser = (user, host) => {
	try {
		const id = typeof user === 'function' ? user(host) : null;
		
		return id === null || id === undefined || id === false ? '' : String(id);
	} catch {
		return '';
	}
};

/** whether the caller of an answer is gone: an HTTP/2 response says so on its stream alone, closed before destroyed */
const callerLeft = (res) => res?.destroyed === true || res?.stream?.closed === true;

/**
 * Calls `report` once with the answer's status and headers, when the answer is final: the app ended it, or its head
 * went out and the connection is done with it. The app's own end() is what tells of a caller who left: such a
 * response says no finish, and one queued behind another on its connection says no close either. Returns the call
 * itself, for a host that knows of an end the response does not show
 */
const onceAnswered = (res, report) => {
	let told = false;
	// the status the head was written with: a later statusCode changes no answer
	let head = null;
	const tell = (status) => {
		if (told === false) {
			told = true;
			report({statusCode: head ?? status, getHeader: (name) => res?.getHeader?.(name)});
		}
	};
	const sent = () => {
		// a reset HTTP/2 stream says finish and close before the app answered, with no head sent
		if (res.headersSent !== false) {
			tell(res.statusCode);
		}
	};
	res?.once?.('finish', sent);
	// the caller left amid the body: the app may never end it
	res?.once?.('close', sent);
	const {writeHead, end} = res ?? {};
	if (typeof writeHead === 'function') {
		res.writeHead = function(...given) {
			try {
				const written = writeHead.apply(this, given);
				// a closed HTTP/2 stream sends no head and drops the status it is given here
				head ??= res.headersSent === false ? given[0] : res.statusCode;
				
				return written;
			} catch (error) {
				// Node 18 throws here, and so from end(), for an HTTP/2 stream the caller reset
				if (callerLeft(res)) {
					tell(given[0]);
				}
				throw error;
			}
		};
	}
	if (typeof end === 'function') {
		res.end = function(...given) {
			const ended = end.apply(this, given);
			tell(res.statusCode);
			
			return ended;
		};
	}
	
	return tell;
};

/**
 * reportRefused() as a Koa middleware, mounted before the app's own: `user`
 * is asked of ctx once the answer is done, so the session or token
 * middleware may come after it, and gives the signed-in account's id or
 * nothing. A caller who left before the app answered is reported as one who
 * waits, a 403 the app throws included. It notes the request as open as well,
 * for the watch on the event loop (requestOpened())
 */
export function koaRefusals({user = null} = {}) {
	return async (ctx, next) => {
		requestOpened(ctx.req, ctx.res, () => ctx.request?.body);
		// as it came: a mounted app reads a shorter path while it runs
		const url = ctx.originalUrl ?? ctx.url;
		const res = ctx.res;
		const tell = onceAnswered(res, (answer) => reportRefused(ctx.req, answer, refusedUser(user, ctx), {url}));
		let over = false;
		let thrown = null;
		// for a caller who left Koa writes no thrown error, so the chain's end is the answer; another status than 403
		// is left to the response, as a middleware before this one may still set it
		const left = () => {
			if (over && callerLeft(res) && (thrown ?? res.statusCode) === 403) {
				tell(403);
			}
		};
		res?.once?.('close', left);
		try {
			return await next();
		} catch (error) {
			// the status Koa answers a thrown error with
			thrown = error?.status || error?.statusCode || 500;
			throw error;
		} finally {
			over = true;
			left();
		}
	};
}

/** the same for Express and connect, as (req, res, next): `user` is asked of req */
export function expressRefusals({user = null} = {}) {
	return (req, res, next) => {
		requestOpened(req, res);
		const url = req.originalUrl ?? req.url;
		onceAnswered(res, (answer) => reportRefused(req, answer, refusedUser(user, req), {url}));
		next?.();
	};
}

/** how often the watch looks at the clock, and the least a host may set as its limit */
const STALL_TICK_MS = 500;
const STALL_MIN_MS = 500;
/** one report of a standstill a minute at most */
const STALL_AGAIN_MS = 60000;
/** how long after a standstill the requests that had queued up behind it are counted */
const STALL_SETTLE_MS = 100;
/** the open requests a report lists, and the most the client keeps note of */
const STALL_LISTED = 20;
const OPEN_MAX = 10000;
/** the answered requests kept until the watch's next look, the newest, and what a line of one ends with */
const STALL_DONE_KEPT = 50;
const STALL_ANSWERED = ', answered as the loop moved again';
/** a GraphQL name, and the first operation a document names: with what follows the name, so a cut one is none */
const OPERATION_NAME = /^[_A-Za-z][_0-9A-Za-z]{0,63}$/;
const OPERATION_IN_QUERY = /^(?:\s|,|#[^\n]*\n)*(?:query|mutation|subscription)\s+([_A-Za-z][_0-9A-Za-z]*)[^_0-9A-Za-z]/;
/** how much of a document is read for it */
const OPERATION_READ = 2048;

let openRequests = new Map(); // request -> {at, method, url, response, body}
let doneRequests = []; // the same entries, each with `done`: answered since the watch's last look
let openedCount = 0;
let stallTimer = null;
let stallDue = 0;
let stallTold = null;
let stallSettling = false;

/** from how many ms a standstill is reported (init's `stallMs`); 0 when the watch is off */
function stallLimit() {
	if (!config) {
		return 0;
	}
	const limit = Number(config.stallMs ?? DEFAULTS.stallMs);
	
	return Number.isFinite(limit) && limit > 0 ? Math.max(STALL_MIN_MS, limit) : 0;
}

/**
 * Notes a request as open until its answer is done, for the report of an event
 * loop that stood still (stallCheck()): when it arrived, its method and its
 * address as it came. `body` gives the parsed body when it is asked, for a
 * GraphQL operation's name. koaRefusals() and expressRefusals() call it, and
 * koaRequests() and expressRequests() for a host that mounts neither. A
 * response that tells no end is not noted: its request would never leave.
 * An answered request is kept until the watch's next look, which alone can
 * tell whether the loop stood still while it was answered. Never throws
 */
export function requestOpened(request, response, body = () => request.body) {
	try {
		if (stallLimit() === 0 || !request || typeof request !== 'object' || typeof response?.once !== 'function'
			|| openRequests.has(request) || openRequests.size >= OPEN_MAX) {
			return;
		}
		const entry = {
			at: performance.now(),
			method: String(request.method ?? '').toUpperCase().slice(0, 16),
			url: String(request.originalUrl ?? request.url ?? ''),
			response,
			body,
		};
		openRequests.set(request, entry);
		openedCount++;
		const done = () => {
			// `finish` and `close` both come here: the first one counts
			if (openRequests.delete(request) === false) {
				return;
			}
			entry.done = performance.now();
			doneRequests.push(entry);
			if (doneRequests.length > STALL_DONE_KEPT) {
				doneRequests.shift();
			}
		};
		response.once('finish', done);
		response.once('close', done);
		watchStalls();
	} catch {
		// the watch is best-effort, never the host's problem
	}
}

/**
 * For a host that mounts no koaRefusals(): a Koa middleware that notes every
 * request as open for the watch on the event loop (requestOpened()). Mount it
 * before the app's own
 */
export function koaRequests() {
	return (ctx, next) => {
		requestOpened(ctx.req, ctx.res, () => ctx.request?.body);
		
		return next();
	};
}

/** the same for Express and connect, as (req, res, next) */
export function expressRequests() {
	return (req, res, next) => {
		requestOpened(req, res);
		next?.();
	};
}

/** starts the watch once: an interval that knows when it is due, and so how late it runs */
function watchStalls() {
	if (stallTimer !== null) {
		return;
	}
	stallDue = performance.now() + STALL_TICK_MS;
	stallTimer = setInterval(() => stallCheck(), STALL_TICK_MS);
	// never holds a process open that is done
	stallTimer.unref?.();
}

/**
 * One look of the watch: how late it comes is how long the event loop stood
 * still. From the limit on, and once a minute at most, the requests open at
 * that moment are read; the report follows a moment later, when the requests
 * that queued up behind the standstill have arrived and are counted. Before
 * the first request is noted there is no watch and nothing to read; a watch
 * that init() switched off stops here. `now` is on performance.now()'s clock.
 * Never throws
 */
export function stallCheck(now = performance.now()) {
	try {
		if (stallTimer === null) {
			return;
		}
		const limit = stallLimit();
		if (limit === 0) {
			clearInterval(stallTimer);
			stallTimer = null;
			openRequests.clear();
			doneRequests = [];
			
			return;
		}
		const due = stallDue;
		const late = now - due;
		stallDue = now + STALL_TICK_MS;
		// every look empties the list: what was answered before this look says nothing about the next
		const answered = doneRequests;
		doneRequests = [];
		if (late < limit || stallSettling || (stallTold !== null && now - stallTold < STALL_AGAIN_MS)) {
			return;
		}
		// the loop was busy from before this look was due: an answer done after that was done as it moved again
		const open = stallOpen(now, answered.filter((entry) => entry.done > due));
		const opened = openedCount;
		stallSettling = true;
		// not unref()ed: a process that ends right after a standstill still says so
		setTimeout(() => {
			stallSettling = false;
			stallReport(late, open, openedCount - opened, now);
		}, STALL_SETTLE_MS);
	} catch {
		// the watch is best-effort, never the host's problem
	}
}

/**
 * The requests that were open through the standstill and are no stream,
 * counted, and STALL_LISTED of them as one line each. First the ones answered
 * as the loop moved again (`answered`), each saying so: such a request was
 * running when the loop stood still, or was answered right behind it. Then
 * the ones still open, the newest first: a request that had just arrived is
 * the likeliest to have been running when the loop stopped
 */
function stallOpen(now, answered) {
	const listed = (entry) => rollupIsStream(entry.response.getHeader?.('content-type')) === false;
	const then = answered.filter(listed).reverse();
	const open = [...openRequests.values()].filter(listed).reverse();
	const lines = [
		...then.slice(0, STALL_LISTED).map((entry) => stallLine(entry, now) + STALL_ANSWERED),
		...open.slice(0, STALL_LISTED).map((entry) => stallLine(entry, now)),
	];
	
	return {count: then.length + open.length, answered: then.length, lines: lines.slice(0, STALL_LISTED)};
}

/** one open request: how long it had been open, its method, its path without the query, its GraphQL operation */
function stallLine(entry, now) {
	const seconds = ((now - entry.at) / 1000).toFixed(1);
	const path = scrub(entry.url.split('?')[0], 200);
	const operation = operationOf(entry);
	
	return `${seconds} s ${entry.method} ${path}` + (operation === '' ? '' : ' ' + operation);
}

/**
 * The GraphQL operations a request names, three of a batch at most: each
 * call's operationName, else the first operation its document names; where the
 * body names none, the operationName in the address. Only a GraphQL name is
 * taken, and nothing else of a body is read
 */
function operationOf(entry) {
	const named = (name) => typeof name === 'string' && OPERATION_NAME.test(name);
	let names = [];
	try {
		const body = entry.body();
		const calls = Array.isArray(body) ? body.slice(0, 3) : [body];
		names = calls.map((call) => named(call?.operationName)
			? call.operationName
			: OPERATION_IN_QUERY.exec(typeof call?.query === 'string' ? call.query.slice(0, OPERATION_READ) : '')?.[1]);
	} catch {
		// a body that cannot be read names nothing
	}
	names = names.filter(named);
	if (names.length === 0) {
		names = [operationInAddress(entry.url)].filter(named);
	}
	
	return names.join(',');
}

/** the operationName of a GraphQL call sent in the address */
function operationInAddress(url) {
	try {
		return new URL(url, 'http://localhost').searchParams.get('operationName');
	} catch {
		return null;
	}
}

/**
 * Reports one standstill as a warning, if somebody waited: a request was open
 * through it, answered as the loop moved again or not yet, or one was taken
 * up right after. The
 * message has one shape, so codesafe keeps every standstill of a project in
 * one issue
 */
function stallReport(late, open, arrived, now) {
	try {
		if (open.count === 0 && arrived === 0) {
			return;
		}
		stallTold = now;
		const extra = {
			stalled_ms: Math.round(late),
			open: open.count,
			answered: open.answered,
			arrived,
			requests: open.lines,
		};
		if (open.count > open.lines.length) {
			extra.more = open.count - open.lines.length;
		}
		const seconds = (late / 1000).toFixed(1);
		const message = `the event loop stood still for ${seconds} s (open requests: ${open.count}, taken up right after: ${arrived})`;
		captureMessage(message, 4, extra).catch(() => {});
	} catch {
		// the watch is best-effort, never the host's problem
	}
}

/**
 * A username reduced to every MASK_GROUP-th character with the rest starred
 * (bob -> b**, merlin -> m***i*) — the same mask every scrub path applies,
 * offered here so a reportRefusal call site is a one-liner. The mask is as
 * long as the value it replaced; past MASK_MAX the stars stop and the real
 * length is stated instead ("[200]"), because a login field holding thousands
 * of characters is someone trying something. A value that is one e-mail
 * address keeps its @ and its whole domain, only the local part is starred
 * (john.doe@example.com -> j***.***@example.com). Masking a mask is a no-op, which
 * the server-side backstop relies on when it scrubs an already-scrubbed report
 * again.
 */
export function maskName(value) {
	value = String(value ?? '');
	if (MASKED_CUT.test(value)) {
		return value;
	}
	
	// an address: only its local part names the person
	const address = WHOLE_EMAIL.exec(value);
	if (address !== null) {
		return maskName(address[1]) + '@' + address[2];
	}
	
	const cut = Math.min(value.length, MASK_MAX);
	let masked = '';
	for (let index = 0; index < cut; index++) {
		masked += index % MASK_GROUP === 0 ? value.charAt(index) : '*';
	}
	
	return value.length > cut ? masked + '[' + value.length + ']' : masked;
}

// a value that is one e-mail address as codesafe finds one in a text
const PROSE_EMAIL = /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i;

/**
 * A login name for a reportRefusal message ("login failed for …"). An e-mail
 * address is returned as typed: codesafe finds an address anywhere in a text,
 * masks its local part, keeps the domain and vaults the original. Anything
 * else is masked here (maskName), because codesafe cannot tell that a bare
 * name in a sentence is one.
 */
export function proseName(name) {
	name = String(name ?? '');
	
	return PROSE_EMAIL.test(name) ? name : maskName(name);
}

// rolling window for reportRefusal() security events — its own budget, so
// neither an error storm nor a credential-stuffing wave can starve the other
let sentSecurityTimes = [];

/** true while the security rolling window has room; false drops the event */
function allowSecurity() {
	const now = Date.now();
	while (sentSecurityTimes.length > 0 && now - sentSecurityTimes[0] > 60000) {
		sentSecurityTimes.shift();
	}
	if (sentSecurityTimes.length >= config.maxSecurityPerMinute) {
		return false;
	}
	sentSecurityTimes.push(now);
	return true;
}

/** the one kind of the app's that counts against a window of its own */
const AUTH_SUCCESS = 'auth_success';

// rolling window for the auth_success reports, apart from allowSecurity()'s:
// the failed logins of a guessing wave spend that one, and the login that
// succeeds after them is the report that an account may have been taken
let sentAuthSuccessTimes = [];

/** true while the auth_success rolling window has room; false drops the event */
function allowAuthSuccess() {
	const now = Date.now();
	while (sentAuthSuccessTimes.length > 0 && now - sentAuthSuccessTimes[0] > 60000) {
		sentAuthSuccessTimes.shift();
	}
	if (sentAuthSuccessTimes.length >= config.maxAuthSuccessPerMinute) {
		return false;
	}
	sentAuthSuccessTimes.push(now);
	return true;
}

/** how much of a text scrubSecrets() reads: the scrubbing's bound, never the text's cap */
const SCRUB_INPUT_MAX = 65536;

/**
 * A piece of request text with its SECRETS gone and its identities kept: the
 * url rules (secret-named params, token-shaped path segments, the app's own
 * `scrub` patterns), then the pair rules a body is scrubbed by (`password=x`,
 * `"token": "x"`, `Bearer x`). The url rules run word by word: a path in a
 * line ends at a space (`GET /reset/<token> (3/1 per 60s)`), where the url
 * scrubber's token-segment rule looks for the end of the url
 */
function scrubSecrets(text, max) {
	try {
		// scrubbed first, cut after: a secret cut in half at the cap no longer
		// looks like one, and a pair cut there grows back to [redacted] past it
		const words = String(text ?? '').slice(0, SCRUB_INPUT_MAX).split(/(\s+)/)
			.map((word) => (word === '' || /^\s+$/.test(word) ? word : scrub(word, SCRUB_INPUT_MAX)));
		
		return scrubText(words.join('')).slice(0, max);
	} catch {
		return '[redacted]';
	}
}

/** what an account does of its own: the two kinds that count against a window of theirs */
const ACCOUNT_KINDS = ['account_created', 'password_reset'];

// rolling window for the sign-ups and completed resets, apart from allowSecurity()'s:
// many of them at once are what codesafe alerts on, so they must not be the ones a wave of failed logins drops
let sentAccountTimes = [];

/** true while the accounts' rolling window has room; false drops the event */
function allowAccounts() {
	const now = Date.now();
	while (sentAccountTimes.length > 0 && now - sentAccountTimes[0] > 60000) {
		sentAccountTimes.shift();
	}
	if (sentAccountTimes.length >= config.maxAccountsPerMinute) {
		return false;
	}
	sentAccountTimes.push(now);
	return true;
}

/**
 * The kinds shield.mjs reports — counted against maxShieldPerMinute, not the app's security budget. Read off
 * SECURITY_KINDS by their prefix: a kind of the Shield's listed there is on this list too
 */
const SHIELD_KINDS = SECURITY_KINDS.filter((kind) => kind.startsWith('shield_'));

// rolling window for the Shield's reports, apart from allowSecurity()'s
let sentShieldTimes = [];

/** true while the Shield's rolling window has room; false drops the event */
function allowShield() {
	const now = Date.now();
	while (sentShieldTimes.length > 0 && now - sentShieldTimes[0] > 60000) {
		sentShieldTimes.shift();
	}
	if (sentShieldTimes.length >= config.maxShieldPerMinute) {
		return false;
	}
	sentShieldTimes.push(now);
	return true;
}

/**
 * Whether the window a kind counts against has room: the Shield's for its kinds, auth_success's own, the one of
 * the sign-ups and completed resets, and the app's for every other kind. A call that answers true has spent one
 * slot of that window
 */
function allowKind(kind) {
	if (SHIELD_KINDS.includes(kind)) {
		return allowShield();
	}
	
	if (ACCOUNT_KINDS.includes(kind)) {
		return allowAccounts();
	}
	
	return kind === AUTH_SUCCESS ? allowAuthSuccess() : allowSecurity();
}

// the Shield's reports handed over in this turn of the event loop, posted together once it ends
let shieldTurn = null;

/**
 * A Shield report into this turn's POST: the reports a host hands over at
 * once — one request's, at the end of its response (shield.mjs) — reach
 * codesafe as one batch, as php-library's sender flushes its queue, so they
 * share the second codesafe dates them by. Resolves once that POST settled
 */
function sendTogether(payload) {
	if (shieldTurn === null) {
		const payloads = [];
		// in `inflight` from the first report on: flush() waits for the batch still to be posted
		shieldTurn = {payloads, done: track(new Promise((resolve) => {
			queueMicrotask(() => {
				shieldTurn = null;
				resolve(deliver(payloads, false));
			});
		}))};
	}
	shieldTurn.payloads.push(payload);
	
	return shieldTurn.done;
}

/**
 * An unhandled rejection's reason as a message. String() throws on a
 * null-prototype object (no toString to call) and on a Symbol-to-primitive
 * trap, and a throw inside the rejection handler is itself fatal — the process
 * exits on the report meant to describe it
 */
function describeReason(reason) {
	try {
		return String(reason);
	} catch {
		try {
			return Object.prototype.toString.call(reason);
		} catch {
			return 'unhandled rejection';
		}
	}
}

// ---- traffic rollups — codesafe's denominator layer ----
//
// The error reports above are numerators; this counts the base rate they
// are read against. One process, real memory: a Map of per-minute counters,
// each completed minute shipped as a single POST — the node analogue of the
// PHP senders' APCu accumulator, with the same wire fragment and the same
// (instance, seq) retry-dedup identity, minted per process so a restart can
// never collide with a seq history it does not own.

/** the verbs worth a per-method counter (codesafe's vocabulary) */
const ROLLUP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];
/** a matched route pattern: printable ASCII, no spaces — never a query
	string or an escape, the two shapes a raw URI would carry */
const ROLLUP_ROUTE = /^\/[!-~]{0,199}$/;
/** POSTs per flush pass — a process waking from a long suspend drains its
	backlog over a few passes instead of firing them all at once */
const ROLLUP_FLUSH_MAX = 5;
/** codesafe rejects fragments older than its skew window — a minute
	this stale is deleted instead of shipped */
const ROLLUP_SKEW_MINUTES = 90;
/** distinct route counters per minute; overflow folds into __other
	(__unmatched never folds — it IS the probe signal) */
const ROLLUP_MAX_ROUTES = 40;
/** duration histogram bounds, milliseconds — a WIRE CONTRACT shared verbatim
	with every sender and codesafe's Codesafe\Stats\Durations: bucket i
	counts durations > bounds[i-1] and <= bounds[i], the 12th bucket is
	everything past the last bound. Fixed for the life of the feature —
	changing it breaks additivity across time. */
const ROLLUP_DURATION_BOUNDS = [25, 50, 100, 200, 400, 800, 1600, 3200, 6400, 12800, 30000];
const ROLLUP_DURATION_BUCKETS = 12;
/** bucket 0's split: nearly every request lands in bucket 0, where a
	percentile reads 12.5 / 23.8 ms whatever the app does, so a duration
	there also counts into one of three parts — at most 5, at most 10, at
	most 25 ms — shipped as the optional durations_fine beside the coarse
	vectors. The coarse contract above stays as it is; a codesafe that
	predates the key ignores it. */
const ROLLUP_DURATION_SPLIT = [5, 10];
const ROLLUP_FINE_PARTS = 3;

let rollupMinutes = new Map(); // minute -> Map(field -> count)
let rollupSeq = 0;
let rollupInstance = '';
let rollupTimer = null;

/**
 * Count one FINISHED response into the current minute's rollup counters —
 * {status, method, route, authed, durationMs, contentType}. Inert unless init() opted in with
 * `rollups: true`. `route` is the matched ROUTE PATTERN or null for a
 * router miss; a 404 status forces `__unmatched` regardless (the error
 * page that renders a 404 carries its own route's identity, which would
 * disguise every probe as a legitimate hit). `authed` true/false when the
 * app can answer, absent when it cannot — no dimension beats a wrong one.
 * `contentType` is the response's Content-Type: a text/event-stream
 * response counts as a request and contributes no duration (its wall time
 * measures the subscription, not the work).
 * Crossing a minute boundary ships the completed minute; the interval
 * from init() covers the idle case. Never throws.
 */
export function observeRequest(info) {
	try {
		if (!config?.rollups) {
			return;
		}
		const minute = Math.floor(Date.now() / 60000);
		let counters = rollupMinutes.get(minute);
		if (!counters) {
			counters = new Map();
			rollupMinutes.set(minute, counters);
		}
		
		const status = Number(info?.status);
		const method = String(info?.method ?? '').toUpperCase();
		const fields = ['requests'];
		if (Number.isInteger(status) && status >= 100 && status <= 599) {
			fields.push('s:' + status);
		}
		if (ROLLUP_METHODS.includes(method)) {
			fields.push('m:' + method);
		}
		// cap the distinct route counters — a caller that slipped
		// request-derived strings past the shape check must not grow this
		// map without bound; the probe signal is exempt. Computed ONCE so
		// the duration histogram below lands under the same name the
		// request counter got — counts and percentiles must never split.
		let route = rollupRoute(status, info?.route);
		if (route !== '__unmatched' && route !== '__other'
			&& !counters.has('r:' + route) && rollupRouteCount(counters) >= ROLLUP_MAX_ROUTES) {
			route = '__other';
		}
		fields.push('r:' + route);
		// null/undefined = the app cannot answer; no dimension at all is
		// better than a wrong split
		if (info?.authed === true || info?.authed === false) {
			fields.push('a:' + (info.authed ? 'yes' : 'no'));
		}
		
		// request wall time in ms — optional; a finite value counts into the
		// fixed histogram buckets (__total always, the route beside it), so
		// codesafe can answer p50/p95 without ever seeing a raw timing.
		// A streaming response (text/event-stream) is held open for as long
		// as the client listens: its wall time measures the subscription,
		// not the work — it counts as a request and contributes no duration
		const duration = rollupIsStream(info?.contentType) ? NaN : Number(info?.durationMs);
		if (Number.isFinite(duration) && duration >= 0) {
			const bucket = rollupBucket(duration);
			fields.push('dt:' + bucket);
			fields.push('d:' + route + ':' + bucket);
			// within bucket 0, its part of the split — the same two ways
			const part = rollupSplit(duration);
			if (part !== null) {
				fields.push('dtf:' + part);
				fields.push('df:' + route + ':' + part);
			}
		}
		
		for (const field of fields) {
			counters.set(field, (counters.get(field) ?? 0) + 1);
		}
		
		// a boundary was crossed: older minutes are complete — ship them now
		// rather than waiting out the interval
		if (rollupMinutes.size > 1) {
			flushRollups();
		}
	} catch {
		// counting is best-effort, never the host's problem
	}
}

/**
 * Count one login into the current minute's rollup counters:
 * observeLogin(true) for one that worked, observeLogin(false) for one the app
 * refused. Two numbers a minute and nothing else: no account, no address.
 * codesafe reads them beside an alert on refused logins ("12 worked, 4
 * refused in the same minutes"), which the reports cannot say: a login that
 * works at its first try is reported nowhere. Call it once per attempt, where
 * the app decides. Inert unless init() opted in with `rollups: true`, and for
 * anything but true or false. Never throws.
 */
export function observeLogin(ok) {
	try {
		if (!config?.rollups || (ok !== true && ok !== false)) {
			return;
		}
		const minute = Math.floor(Date.now() / 60000);
		let counters = rollupMinutes.get(minute);
		if (!counters) {
			counters = new Map();
			rollupMinutes.set(minute, counters);
		}
		const field = 'l:' + (ok ? 'ok' : 'failed');
		counters.set(field, (counters.get(field) ?? 0) + 1);
		
		// a boundary was crossed: ship the minutes that are over, as observeRequest() does
		if (rollupMinutes.size > 1) {
			flushRollups();
		}
	} catch {
		// counting is best-effort, never the host's problem
	}
}

/**
 * The route counter name. A 404 answer matched nothing this app serves,
 * whatever pattern the caller passed; an absent route is a router miss;
 * anything not shaped like a pattern (or carrying a '?' or '%', the raw-URI
 * tells) collapses to __other rather than becoming a counter name.
 */
function rollupRoute(status, route) {
	if (status === 404 || route === undefined || route === null || route === '') {
		return '__unmatched';
	}
	if (route === '__unmatched' || route === '__other') {
		return route;
	}
	route = String(route);
	if (!ROLLUP_ROUTE.test(route) || route.includes('?') || route.includes('%')) {
		return '__other';
	}
	return route;
}

/** the histogram bucket one duration falls into: first bound >= value,
	else the overflow bucket */
function rollupBucket(ms) {
	for (let i = 0; i < ROLLUP_DURATION_BOUNDS.length; i++) {
		if (ms <= ROLLUP_DURATION_BOUNDS[i]) {
			return i;
		}
	}
	return ROLLUP_DURATION_BUCKETS - 1;
}

/** the part of bucket 0's split one duration falls into — at most 5, at
	most 10, at most 25 ms — or null past bucket 0 */
function rollupSplit(ms) {
	if (ms > ROLLUP_DURATION_BOUNDS[0]) {
		return null;
	}
	for (let i = 0; i < ROLLUP_DURATION_SPLIT.length; i++) {
		if (ms <= ROLLUP_DURATION_SPLIT[i]) {
			return i;
		}
	}
	return ROLLUP_FINE_PARTS - 1;
}

/** a text/event-stream response, whatever its case or charset suffix — the
	media type the endpoint declares, never a guess from route or timing */
function rollupIsStream(contentType) {
	return /^\s*text\/event-stream\b/i.test(String(contentType ?? ''));
}

/** distinct route counters a minute already holds */
function rollupRouteCount(counters) {
	let count = 0;
	for (const field of counters.keys()) {
		if (field.startsWith('r:')) {
			count++;
		}
	}
	return count;
}

/**
 * Ship every COMPLETE minute (oldest first, up to ROLLUP_FLUSH_MAX per
 * pass — the interval drains any backlog); a minute codesafe would
 * refuse as stale (a laptop suspend, a stopped debugger) is deleted, not
 * shipped. The current minute stays and keeps accumulating.
 */
function flushRollups() {
	try {
		if (!config?.rollups) {
			return;
		}
		const current = Math.floor(Date.now() / 60000);
		const complete = [...rollupMinutes.keys()]
			.filter((minute) => minute < current)
			.sort((a, b) => a - b);
		
		let shipped = 0;
		for (const minute of complete) {
			const counters = rollupMinutes.get(minute);
			// too stale for codesafe's skew window — dropped unshipped
			if (minute < current - ROLLUP_SKEW_MINUTES) {
				rollupMinutes.delete(minute);
				continue;
			}
			if (shipped >= ROLLUP_FLUSH_MAX) {
				break; // the next pass continues
			}
			rollupMinutes.delete(minute);
			shipRollup(minute, counters);
			shipped++;
		}
	} catch {
		// flushing is best-effort
	}
}

/**
 * One minute's counters as the fragment codesafe's rollup endpoint
 * validates — the same shape every PHP sender posts. Fire-and-forget:
 * codesafe answers a duplicate (instance, seq) with a 2xx anyway.
 */
function shipRollup(minute, counters) {
	// the host's extra counters for this minute (the Shield's hits) — a hook that
	// throws adds nothing, the fragment ships as it would have
	if (typeof config.rollupExtra === 'function') {
		try {
			for (const [field, count] of Object.entries(config.rollupExtra(minute) ?? {})) {
				if (Number.isInteger(count) && count > 0 && /^s[obemapu]:\d+$/.test(field)) {
					counters.set(field, (counters.get(field) ?? 0) + count);
				}
			}
		} catch {
			// never break the host
		}
	}
	const payload = {
		v: 1,
		type: 'rollup',
		// what sent it, as every report says: codesafe learns which client a server runs
		client: CLIENT,
		host: machine(),
		// pid + ms epoch in base36: a recycled pid after a restart is still
		// a NEW identity, so codesafe's dedup set for the old process can
		// never answer for this one's fresh seq counter
		instance: rollupInstance ||= 'p' + process.pid + '-' + Date.now().toString(36),
		seq: ++rollupSeq,
		minute,
		requests: 0,
		status: {},
		methods: {},
		routes: {},
		authed: {},
	};
	
	const durations = {};
	const fine = {};
	for (const [field, count] of [...counters.entries()].sort(([a], [b]) => a < b ? -1 : 1)) {
		if (field === 'requests') {
			payload.requests = count;
		} else if (field.startsWith('s:')) {
			payload.status[field.slice(2)] = count;
		} else if (field.startsWith('m:')) {
			payload.methods[field.slice(2)] = count;
		} else if (field.startsWith('dt:')) {
			(durations.__total ??= new Array(ROLLUP_DURATION_BUCKETS).fill(0))[Number(field.slice(3))] = count;
		} else if (field.startsWith('d:')) {
			// the bucket index is whatever follows the LAST colon — route
			// patterns may carry colons of their own (/user/:id)
			const cut = field.lastIndexOf(':');
			const route = field.slice(2, cut);
			(durations[route] ??= new Array(ROLLUP_DURATION_BUCKETS).fill(0))[Number(field.slice(cut + 1))] = count;
		} else if (field.startsWith('dtf:')) {
			(fine.__total ??= new Array(ROLLUP_FINE_PARTS).fill(0))[Number(field.slice(4))] = count;
		} else if (field.startsWith('df:')) {
			const cut = field.lastIndexOf(':');
			const route = field.slice(3, cut);
			(fine[route] ??= new Array(ROLLUP_FINE_PARTS).fill(0))[Number(field.slice(cut + 1))] = count;
		} else if (field.startsWith('r:')) {
			payload.routes[field.slice(2)] = count;
		} else if (field.startsWith('a:')) {
			payload.authed[field.slice(2)] = count;
		} else if (field.startsWith('l:')) {
			// only a site that counts its logins sends the section
			(payload.logins ??= {})[field.slice(2)] = count;
		} else if (field.startsWith('so:')) {
			(payload.shield_observe ??= {})[field.slice(3)] = count;
		} else if (field.startsWith('sb:')) {
			(payload.shield_block ??= {})[field.slice(3)] = count;
		} else if (field.startsWith('se:')) {
			(payload.shield_entry ??= {})[field.slice(3)] = count;
		} else if (field.startsWith('sm:')) {
			(payload.shield_match ??= {})[field.slice(3)] = count;
		} else if (field.startsWith('sa:')) {
			(payload.shield_authed ??= {})[field.slice(3)] = count;
		} else if (field.startsWith('sp:')) {
			(payload.shield_spared ??= {})[field.slice(3)] = count;
		} else if (field.startsWith('su:')) {
			(payload.shield_unread ??= {})[field.slice(3)] = count;
		}
	}
	// only when something was timed — and codesafe requires __total to
	// ride along whenever the map is non-empty
	if (durations.__total) {
		payload.durations = durations;
		// counted with the coarse bucket, so it rides only beside the vector
		// it splits — and only when something landed in bucket 0
		if (Object.keys(fine).length > 0) {
			payload.durations_fine = fine;
		}
	}
	
	// tracked like a report: a flush() before an exit lets it land too
	track(fetch(config.url + '/api/v1/ingest/rollup', {
		method: 'POST',
		headers: {
			'Content-Type': 'application/json',
			'X-Codesafe-Key': config.key,
			'X-Console-Key': config.key, // the name an instance older than the rename reads
		},
		body: JSON.stringify(payload),
		redirect: 'manual',
		signal: AbortSignal.timeout(config.timeoutMs),
	}).then(heard).catch(() => {
		// reporting is best-effort
	}));
}

/** a 2xx answer's `shield` — the project's Shield ruleset version — to the app's shieldNudge; never a reason to fail */
async function heard(response) {
	const status = Number(response?.status) || 0;
	if (typeof config.shieldNudge !== 'function' || status < 200 || status >= 300) {
		return;
	}
	try {
		const answer = await response.json();
		if (typeof answer?.shield === 'string') {
			config.shieldNudge(answer.shield);
		}
	} catch {
		// an answer without a body, or a nudge that throws: the report stands
	}
}

function buildContext(extra) {
	let contextExtra = {};
	try {
		contextExtra = typeof config.context === 'function' ? config.context() : {};
	} catch {
		// context hook must not break reporting
	}
	
	const context = {
		host: hostname(),
		args: scrubArgs(process.argv),
		dir: process.cwd(),
	};
	
	// reserved keys become indexed context fields, the rest stays extra;
	// urls and request bags may arrive unscrubbed from the caller
	// `server` is the machine under the name its rollups come under: codesafe tells by it on which
	// of the project's servers an error is; a name the application gives itself stays
	const merged = {server: machine(), ...diagnostics(), ...contextExtra, ...extra};
	// read as observeRequest() reads it, so '404' names the route as 404 does,
	// and before the loop below moves the status out of the bag
	// a Symbol or a null-prototype object makes Number() throw
	const rawStatus = merged.status;
	const status = typeof rawStatus === 'number' || typeof rawStatus === 'string' ? Number(rawStatus) : NaN;
	for (const key of CONTEXT_KEYS) {
		if (key === 'route') {
			// the traffic rollup's name for the request, never the uri: a pattern
			// is kept in the rollup's vocabulary; a null route is a router miss
			// except on a 2xx, where middleware may have answered it, so none is
			// sent; an absent one stays absent
			if (typeof merged[key] === 'string' && merged[key] !== '') {
				context.route = rollupRoute(status, merged[key]);
			} else if (merged[key] === null && Number.isInteger(status) && status >= 100 && status <= 599
				&& (status < 200 || status > 299)) {
				context.route = '__unmatched';
			}
		} else if (merged[key] !== undefined && merged[key] !== null && merged[key] !== '') {
			if (key === 'uri' || key === 'referer') {
				// secrets out, identities kept: codesafe masks and vaults them
				context[key] = scrub(merged[key], 2000);
			} else if (key === 'request') {
				// the request data keeps its e-mail addresses and usernames:
				// codesafe masks them on arrival and keeps the original encrypted
				// for an audited reveal and a replay; secrets are dropped here
				context[key] = scrubBag(merged[key]);
			} else {
				context[key] = merged[key];
			}
		}
		delete merged[key];
	}
	// identities raw (codesafe masks every extra string on arrival and keeps
	// the originals for a reveal); secret-named keys dropped as always
	context.extra = scrubBag(merged);
	
	return context;
}

/**
 * Indexed request context from any http.IncomingMessage-shaped object
 * (plain node, Express, Koa's ctx.req) — pass into captureException's
 * extra: method, uri, ip, ua, referer, and the traceId of a valid
 * incoming W3C traceparent header (what the browser client sends), so
 * frontend and backend errors of one request share a trace id.
 *
 * The response status the request ENDED with rides along when it is known
 * (docs/sender.md `context.status` — codesafe indexes it, "every 500"
 * is a filter): from the response you pass as the second argument (an
 * http.ServerResponse, Express's res, Koa's ctx.res), else from `req.res`
 * where the framework attaches it (Express does). An error reported before
 * the status is decided — a handler that has not answered yet — sends none;
 * codesafe never guesses one.
 *
 * The optional third argument is the route the app matched, the same pattern
 * observeRequest() takes. Null means routing ran and nothing matched; on a
 * 2xx, or without a known status, no route is sent then, because the client cannot tell middleware that
 * answered from a miss — an app whose not-found handler answers 2xx passes the
 * string '__unmatched' itself. Leave the argument out when the route is not
 * known: no route is sent then either.
 */
export function contextFromRequest(request, response = null, route = undefined) {
	const context = {};
	try {
		if (!request || typeof request !== 'object') {
			return context;
		}
		const headers = request.headers ?? {};
		if (request.method) {
			context.method = String(request.method).toUpperCase();
		}
		if (request.url) {
			context.uri = scrub(request.url, 2000);
		}
		const status = Number((response ?? request.res)?.statusCode);
		if (Number.isInteger(status) && status >= 100 && status <= 599) {
			context.status = status;
		}
		if (typeof route === 'string' || route === null) {
			context.route = route;
		}
		const ip = clientAddress(request);
		if (ip) {
			context.ip = String(ip).slice(0, 45);
		}
		if (headers['user-agent']) {
			context.ua = String(headers['user-agent']).slice(0, 512);
		}
		if (headers.referer) {
			context.referer = scrub(headers.referer, 2000);
		}
		const trace = /^[0-9a-f]{2}-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$/
			.exec(String(headers.traceparent ?? ''));
		if (trace !== null && trace[1] !== '00000000000000000000000000000000') {
			context.traceId = trace[1];
		}
		// what codesafe's REPLAY needs to re-issue the request that FAILED
		// (sender.md §context.request): the body with its content type and the
		// headers that change what the app answers. Node never has the body on
		// its own — this is whatever a body parser already put on req.body.
		const bag = requestBag(request, headers);
		if (Object.keys(bag).length > 0) {
			context.request = {...(context.request ?? {}), ...bag};
		}
	} catch {
		// request context is best-effort
	}
	return context;
}

/**
 * The visitor's address for one request — what `context.ip` reports, and
 * what codesafe's reputation and blocklist credit an attack to.
 *
 * The socket's peer is the only address the network guarantees;
 * x-forwarded-for is a claim by whoever connected. So the header is read ONLY
 * when the peer is one of `trustedProxies` (init's, or the list passed here),
 * and the chain is walked RIGHT TO LEFT: every proxy appends the address it
 * saw, so the right-most hop that is not one of ours is the first one nobody
 * we trust could have written. The left-most entry is whatever the client
 * sent: taking it would let any visitor put any address, a victim's included,
 * onto the blocklist.
 * A malformed hop stops the walk (the hops behind it cannot be reasoned
 * about) and the peer answers; so does a chain of nothing but proxies.
 * The rule of php-library's Ovos\Client::getIp, line for line.
 */
export function clientAddress(request, trustedProxies = config?.trustedProxies ?? []) {
	const remote = normalizeAddress(request?.socket?.remoteAddress ?? '');
	const trusted = proxyList(trustedProxies);
	if (trusted === null || !isTrustedHop(trusted, remote)) {
		return remote;
	}
	// right to left: the nearest hop first
	const chain = String(request?.headers?.['x-forwarded-for'] ?? '').split(',').reverse();
	for (const entry of chain) {
		const hop = normalizeAddress(entry);
		if (isIP(hop) === 0) {
			break;
		}
		if (!isTrustedHop(trusted, hop)) {
			return hop;
		}
	}
	
	return remote;
}

/**
 * What proxies really put in a chain, as a bare address: a port
 * (192.0.2.1:52631), an IPv6 literal's brackets ([2001:db8::1]:443), the
 * IPv4-mapped form a dual-stack socket reports (::ffff:192.0.2.1), whitespace
 */
function normalizeAddress(address) {
	let value = String(address ?? '').trim();
	if (value.startsWith('[')) {
		const closing = value.indexOf(']');
		value = closing === -1 ? '' : value.slice(1, closing);
	} else if ((value.match(/:/g) ?? []).length === 1) { // one colon: a v4 address and its port
		value = value.slice(0, value.indexOf(':'));
	}
	const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(value);
	
	return mapped ? mapped[1] : value;
}

/** one BlockList per configured list, built once — null for an empty list; keyed by the array itself */
const proxyLists = new WeakMap();

function proxyList(ranges) {
	if (!Array.isArray(ranges) || ranges.length === 0) {
		return null;
	}
	if (proxyLists.has(ranges)) {
		return proxyLists.get(ranges);
	}
	const list = new BlockList();
	let added = 0;
	for (const range of ranges) {
		const [network, bits] = String(range).trim().split('/');
		const family = isIP(network);
		// a prefix is digits: Number('') is 0, so '10.0.0.0/' read as /0 —
		// every address on the internet a trusted proxy
		if (family === 0 || (bits !== undefined && /^\d{1,3}$/.test(bits) === false)) {
			continue;
		}
		const type = family === 4 ? 'ipv4' : 'ipv6';
		const prefix = bits === undefined ? (family === 4 ? 32 : 128) : Number(bits);
		if (!Number.isInteger(prefix) || prefix < 0 || prefix > (family === 4 ? 32 : 128)) {
			continue;
		}
		list.addSubnet(network, prefix, type);
		added++;
	}
	const built = added > 0 ? list : null;
	proxyLists.set(ranges, built);
	
	return built;
}

function isTrustedHop(list, address) {
	const family = isIP(address);
	
	return family !== 0 && list.check(address, family === 4 ? 'ipv4' : 'ipv6');
}

/** the standard header names worth sending; the app's own `x-…` go too */
const REPLAY_HEADERS = ['accept', 'accept-language', 'accept-charset', 'accept-encoding',
	'content-type', 'x-requested-with'];
// never sent: the forwarding family describes the END USER (their address, the
// host they asked for), and a replay carrying them would claim to come from
// that person through headers apps trust for rate limits, geo and access
const REPLAY_HEADERS_NEVER = ['x-forwarded-for', 'x-forwarded-host', 'x-forwarded-port',
	'x-forwarded-proto', 'x-forwarded-server', 'x-real-ip', 'forwarded'];
const REPLAY_HEADERS_MAX = 24;
const REPLAY_HEADER_VALUE_MAX = 1024;
// the browser's Fetch Metadata, sent first and as tokens (fetchHeaders()): codesafe
// reads them to tell a request a page on another site made a visitor's browser
// send (an image, a script) from one the visitor or a scanner sent
const FETCH_HEADERS = ['sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-dest', 'sec-fetch-user'];
const FETCH_VALUE_MAX = 32;

/**
 * FETCH_HEADERS out of a request's headers (node's lowercase names), each
 * value a token: lowercase, nothing but [a-z0-9?-], FETCH_VALUE_MAX
 * characters; a header without a token is left out
 */
function fetchHeaders(headers) {
	const kept = {};
	for (const name of FETCH_HEADERS) {
		const value = headers?.[name];
		const token = ['string', 'number', 'boolean'].includes(typeof value)
			? String(value).toLowerCase().replace(/[^a-z0-9?-]/g, '').slice(0, FETCH_VALUE_MAX) : '';
		if (token !== '') {
			kept[name] = token;
		}
	}
	return kept;
}

/**
 * contentType / body / headers for codesafe's replay (sender.md
 * §context.request). The body is only ever what a body parser already put on
 * req.body — this never reads the stream, which is consumed by the time an
 * error is reported. Secrets go the way they go everywhere else: the bag
 * through scrubBag(), a raw string through the same key-name rule read out of
 * the punctuation a body is written in.
 */
function requestBag(request, headers) {
	const bag = {};
	try {
		const contentType = String(headers['content-type'] ?? '').trim();
		if (contentType !== '') {
			bag.contentType = contentType.slice(0, 128);
		}
		// the browser's Fetch Metadata first: the cap never pushes it out
		const kept = fetchHeaders(headers);
		let count = Object.keys(kept).length;
		// the standard ones and the app's own x-…; never a secret-named or a forwarding one
		for (const [name, value] of Object.entries(headers)) {
			if (count >= REPLAY_HEADERS_MAX) {
				break;
			}
			const key = String(name).toLowerCase();
			if (SCRUB_KEYS.test(key) || REPLAY_HEADERS_NEVER.includes(key)
				|| (!REPLAY_HEADERS.includes(key) && !key.startsWith('x-'))) {
				continue;
			}
			kept[key] = String(value).slice(0, REPLAY_HEADER_VALUE_MAX);
			count++;
		}
		if (count > 0) {
			bag.headers = kept;
		}
		// a multipart body is never logged: binary, huge, and its fields are
		// already parsed out
		const body = request.body;
		if ((body ?? null) !== null && !contentType.toLowerCase().startsWith('multipart/form-data')) {
			const raw = typeof body === 'string' ? body : JSON.stringify(body);
			if (typeof raw === 'string' && raw !== '' && raw !== '{}') {
				// parsed, not pattern-matched: a body is a structured document,
				// and reading it as free text misses secrets. An endpoint whose
				// purpose is to receive a password logs no body at all.
				const reduced = redactBody(raw, contentType, request.url ?? '');
				if (reduced !== null) {
					bag.body = reduced;
				}
			}
		}
	} catch {
		// best-effort like the rest of the context
	}
	return bag;
}

/**
 * A raw body scrubbed by the same secret NAMES as a bag, read out of the
 * punctuation a body is written in: `"password": "x"`, `password=x`. An auth
 * scheme counts as part of the value, so `Bearer x` collapses whole.
 * Idempotent — codesafe scrubs again server-side. Secrets only: e-mail
 * addresses and usernames stay as written, codesafe masks and vaults them.
 */
function scrubText(text) {
	// SCRUB_KEYS' own source, spliced in — never a copy of that list, or a
	// name added there would silently stop applying to bodies. Its groups
	// stop capturing first: a capturing group here shifts every numbered
	// backreference below and the search would match nothing.
	const names = SCRUB_KEYS.source.replace(/\((?!\?)/g, '(?:');
	// the NAME half, shared by the three pair passes. The class either side
	// takes [ and ]: `opts[api_key]` is how a form posts a nested field.
	const name = String.raw`(["']?)([A-Za-z0-9_.\-\[\]]{0,24}(?:` + names
		+ String.raw`)[A-Za-z0-9_.\-\[\]]{0,24})\1`;
	const sep = String.raw`(\s*(?:=>|[:=])\s*)`;
	const scheme = String.raw`(?:(?:bearer|basic|token|digest)\s+)?`;
	
	// a QUOTED value, running to its own closing quote, whitespace and escapes
	// included: a value class without whitespace could never reach the closing
	// quote, and a password with a space in it would not be redacted at all.
	let out = redactPairs(text, new RegExp(name + sep + String.raw`(["'])` + scheme
		+ String.raw`((?:\\.|(?!\4)[^\\])*)\4`, 'gi'));
	
	// the same pair quoted with ESCAPED quotes — a string inside a JSON
	// string, which is how a GraphQL query arrives. The passes above would read
	// the lone backslash as the value and leave the credential in place.
	out = redactPairs(out, new RegExp(name + sep + String.raw`(\\["'])` + scheme
		+ String.raw`((?:(?!\4).)*)\4`, 'gi'));
	
	// an UNQUOTED value, ending at the punctuation around it. Its class begins
	// with neither a quote nor a backslash, so a pair either pass above
	// answered is never matched twice; `>` is excluded because the separator
	// would otherwise give up the `=>` and match it as a value.
	out = redactPairs(out, new RegExp(name + sep + '()' + scheme
		+ String.raw`([^"'\s,;)&}>\\]{1,512})`, 'gi'));
	
	// <password>x</password>. The separators above are `=>`, `:` and `=`; XML
	// puts the name and the value either side of a `>`, which none of them reads.
	out = out.replace(new RegExp(String.raw`<([A-Za-z0-9_.:\-]{0,24}(?:` + names
		+ String.raw`)[A-Za-z0-9_.:\-]{0,24})((?:\s[^>]*)?)>([^<]*)<\/\1\s*>`, 'gi'),
		(match, tag, attrs) => '<' + tag + attrs + '>[redacted]</' + tag + '>');
	
	return out;
}

/**
 * One "<name> = <value>" pass: the shared callback for the three patterns,
 * which differ only in how the value ends. An EMPTY value says a field was
 * sent with nothing in it, which carries nothing.
 */
function redactPairs(text, pattern) {
	return text.replace(pattern, (match, q1, name, sep, q2, value) => value === ''
		? match
		: q1 + name + q1 + sep + q2 + '[redacted]' + q2);
}

/** endpoints that exist to RECEIVE credentials — their body never leaves */
const CREDENTIAL_ROUTES = [
	'wp-login.php', 'xmlrpc.php', '/wp-json/jwt-auth/', '/oauth/token',
	'/oauth2/token', '/login', '/signin', '/sign-in', '/session', '/register',
	'/password/reset', '/password-reset', '/user/password', '/auth/token',
];

/** the most of a body that is sent; XML and plain text are cut to it before they are scrubbed */
const BODY_STRUCTURE_MAX = 8192;

/**
 * The raw body, reduced to something that can be stored: parsed, handed to the
 * key-based scrubber (scrubBag, which walks keys and so sees every field named
 * like a secret), text-scrubbed inside its string values, re-encoded.
 *
 * A JSON body that will not parse is dropped rather than handed to the text
 * search alone, which misses what the parse would have found. Null: send no
 * body.
 */
function redactBody(raw, contentType, uri) {
	const path = String(uri ?? '').toLowerCase();
	if (CREDENTIAL_ROUTES.some((route) => path.includes(route))) {
		return null;
	}
	
	const type = String(contentType ?? '').toLowerCase();
	
	// no content type: most often a parsed body requestBag() re-encoded as JSON
	if (type === '' || type.includes('json')) {
		try {
			const decoded = JSON.parse(raw);
			if (decoded !== null && typeof decoded === 'object') {
				return fitBody(JSON.stringify(scrubStrings(scrubBag(decoded))));
			}
			
			return typeof decoded === 'string'
				? fitBody(JSON.stringify(scrubText(decoded)))
				: fitBody(raw);
		} catch {
			return null; // truncated, malformed, or not JSON after all
		}
	}
	
	if (type.includes('x-www-form-urlencoded')) {
		// the values arrive DECODED, the other half of why parsing matters: the
		// text search never decodes, so in `note=password%3A%20x` it would see no
		// separator
		const params = new URLSearchParams(raw);
		const fields = {};
		for (const [key, value] of params) {
			fields[key] = value;
		}
		if (Object.keys(fields).length === 0) {
			return null;
		}
		
		return fitBody(new URLSearchParams(scrubStrings(scrubBag(fields))).toString());
	}
	
	if (type.includes('xml')) {
		let body = raw.slice(0, BODY_STRUCTURE_MAX);
		// XML-RPC names nothing — the password is the second positional
		// <string> — so the call is reduced to its SHAPE, method names kept.
		// A system.multicall carrying two hundred wp.getUsersBlogs IS the
		// signal, stated more plainly than the credentials stated it.
		if (/<methodCall[\s>]/i.test(body)) {
			body = body.replace(
				/(<name>\s*methodName\s*<\/name>\s*<value>\s*<string>)([^<]*)(<\/string>)|<string>([^<]*)<\/string>/gi,
				(match, kept, keptValue, close, value) => kept !== undefined
					? match
					: '<string>[redacted:' + String(value ?? '').length + ']</string>');
		}
		
		return fitBody(scrubText(body));
	}
	
	return fitBody(scrubText(raw.slice(0, BODY_STRUCTURE_MAX)));
}

/**
 * The text scrubber over every string VALUE in a parsed tree, after the key
 * walk has had it. Both are needed: the key walk answers a field NAMED like a
 * credential, this answers one hiding inside an ordinary field's free text.
 */
function scrubStrings(data) {
	if (Array.isArray(data)) {
		return data.map((item) => scrubStrings(item));
	}
	
	if (data === null || typeof data !== 'object') {
		return typeof data === 'string' ? scrubText(data) : data;
	}
	
	const out = {};
	for (const [key, value] of Object.entries(data)) {
		out[key] = scrubStrings(value);
	}
	
	return out;
}

/** a reduced body, or null when there is nothing left worth sending */
function fitBody(body) {
	if (typeof body !== 'string' || body.trim() === '') {
		return null;
	}
	
	return body.slice(0, BODY_STRUCTURE_MAX);
}

/** the machine's name as codesafe keeps a server's: its rollups come under it, and every report names it */
function machine() {
	return hostname().replace(/[^A-Za-z0-9._-]/g, '-').slice(0, 64);
}

/** process snapshot sent with every report */
function diagnostics() {
	try {
		const memory = process.memoryUsage();
		return {
			node: process.version,
			pid: process.pid,
			uptimeSec: Math.round(process.uptime()),
			rssMb: Math.round(memory.rss / 1048576),
			heapMb: Math.round(memory.heapUsed / 1048576),
		};
	} catch {
		return {};
	}
}

/**
 * Wrap global fetch: on rejection, tag the error with the request and a
 * stack captured at call time — network TypeErrors carry none of their own.
 */
function instrumentFetch() {
	// a wrapper of ours, or of a pre-rename copy of this client (__ovosConsole)
	if (typeof globalThis.fetch !== 'function' || globalThis.fetch.__ovosCodesafe || globalThis.fetch.__ovosConsole) {
		return;
	}
	
	const original = globalThis.fetch;
	const wrapped = function (input, options) {
		let info = null;
		try {
			info = {
				method: String(options?.method || input?.method || 'GET').toUpperCase(),
				url: String(input?.url || input || ''),
				callStack: callSite(),
				started: Date.now(),
			};
			// never trace our own reporting traffic
			if (config?.url && info.url.startsWith(config.url)) {
				info = null;
			}
		} catch {
			// instrumentation must never break the call
		}
		
		const result = original.apply(this, arguments);
		if (!info || typeof result?.then !== 'function') {
			return result;
		}
		
		return result.then(
			(response) => response,
			(error) => {
				try {
					if (error && typeof error === 'object') {
						// non-enumerable: the error is the HOST's — its own logger,
						// JSON.stringify, a spread or Bugsnag's metadata walk must not
						// find our bookkeeping in it
						Object.defineProperty(error, '__ovosCodesafeRequest', {
							value: {
								method: info.method,
								url: scrub(info.url, 500),
								status: 0,
								durationMs: Date.now() - info.started,
								callStack: info.callStack,
							},
							enumerable: false,
							configurable: true,
							writable: true,
						});
					}
				} catch {
					// a frozen reason just loses its request context
				}
				throw error;
			},
		);
	};
	wrapped.__ovosCodesafe = true;
	globalThis.fetch = wrapped;
}

// source-context caps — the same contract as the PHP sender's
// SourceContext: best-effort, capped, null when the frame isn't a
// readable file on disk
const CODE_RADIUS = 5;
const CODE_MAX_LINE = 240;
const CODE_MAX_FILE_BYTES = 2097152; // 2 MiB

/**
 * Where an error was thrown — the first stack frame that points at a real
 * file (node: internals and eval frames are skipped). A frameOf() or null;
 * opens no file, must never throw.
 */
function throwSite(error) {
	try {
		return topFrame(error.stack, stackHeader(error));
	} catch {
		return null;
	}
}

/**
 * What V8 opens a stack with: the error's own `Name: message` — '' when
 * it cannot be read
 */
function stackHeader(error) {
	try {
		return String(error);
	} catch {
		return '';
	}
}

/** the files a frame may name: JavaScript and TypeScript source */
const SOURCE_FILE = /\.(?:[cm]?[jt]s|[jt]sx)$/;

/** a path on another machine (\\host\share, //host/share): looking its file up would call that machine */
const NETWORK_PATH = /^[\\/]{2}/;

/**
 * The first "    at … (file:line:col)" frame that names a file by its path.
 *
 * A stack opens with the error's message, and a message is the request's
 * words as often as the app's: `Invalid id: (.env:1:1)` must not make the
 * client open the file it names and send its lines as source context. So
 * the header is cut off first, only an indented `at …` line is a frame,
 * and its file must be absolute (V8 never writes a relative one) — any one
 * of the three stops a message that dresses up as a frame. A message changed
 * after the stack was captured leaves a header nobody can cut, so a frame
 * names a source file (SOURCE_FILE) or it is none: whatever a message says,
 * no .env, key or password file is opened or named. Nor is a file on
 * another machine (NETWORK_PATH): a message that names one would have this
 * one call it.
 */
function topFrame(stack, header = '') {
	const text = String(stack ?? '');
	for (const line of text.slice(headerLength(text, header)).split('\n').slice(0, 12)) {
		const frame = frameOf(line);
		if (frame !== null) {
			return frame;
		}
	}
	return null;
}

/** how much of a stack is its header; 0 when the stack does not open with it */
function headerLength(stack, header) {
	return header !== '' && stack.startsWith(header) ? header.length : 0;
}

/**
 * One line of a stack as a frame: {file, line, column, text}, `text` the
 * position as the line writes it. null for a line that is no frame in a
 * file topFrame() lets this client name
 */
function frameOf(line) {
	if (/^\s+at\s/.test(line) === false) {
		return null;
	}
	const match = /\((.+?):(\d+):(\d+)\)\s*$/.exec(line)
		?? /at\s+(?:async\s+)?(.+?):(\d+):(\d+)\s*$/.exec(line);
	if (!match) {
		return null;
	}
	let file = match[1];
	// not real source on disk: internals, eval, bundler pseudo-urls
	if (/^(node:|data:|webpack)/.test(file) || file.includes('evalmachine') || file === '[eval]') {
		return null;
	}
	if (file.startsWith('file://')) {
		try {
			file = fileURLToPath(file);
		} catch {
			return null;
		}
	}
	// asked of the decoded path: a url's query could end in .js
	if (isAbsolute(file) === false || NETWORK_PATH.test(file) || SOURCE_FILE.test(file) === false) {
		return null;
	}
	return {file, line: Number(match[2]), column: Number(match[3]), text: `${match[1]}:${match[2]}:${match[3]}`};
}

/** the capped line window of a file; null when it is missing, huge or short */
async function readWindow(file, line) {
	if (!(line >= 1)) {
		return null;
	}
	try {
		const info = await stat(file);
		if (!info.isFile() || info.size > CODE_MAX_FILE_BYTES) {
			return null;
		}
		return windowOf(await readFile(file, 'utf8'), line);
	} catch {
		return null;
	}
}

/** ±CODE_RADIUS lines of a text around `line`, each capped; null when the text has no such line */
function windowOf(text, line) {
	const all = text.split(/\r?\n/);
	if (!(line >= 1) || line > all.length) {
		return null;
	}
	const start = Math.max(1, line - CODE_RADIUS);
	const end = Math.min(all.length, line + CODE_RADIUS);
	const lines = [];
	for (let n = start; n <= end; n++) {
		let text = all[n - 1].replace(/\s+$/, '');
		if (text.length > CODE_MAX_LINE) {
			text = text.slice(0, CODE_MAX_LINE) + '…';
		}
		lines.push(text);
	}
	return {start, line, lines};
}

// Source maps. A build that compiles TypeScript (tsc, swc, esbuild) can write
// a map beside each file it emits, `x.js.map`, and V8 reports a frame where
// the emitted file ran. The map says which source line that is, so a report
// names `src/x.ts:439` and not `build/x.js:812`. Only that one file is read:
// no `sourceMappingURL` comment is followed (it names a place to fetch), no
// map inside a file is decoded, no index map (`sections`) is read
const MAP_MAX_BYTES = 4194304; // 4 MiB: a larger map is not read
const MAPS_MAX = 32; // parsed maps kept, the busiest files'
const MAPS_MAX_BYTES = 16777216; // and 16 MiB of their text at most
const MAP_MISSES_MAX = 512; // files known to have no map
const MAP_SITES_MAX = 512; // positions kept with what their map said
const MAP_FRAMES = 20; // frames of one stack asked, as codesafe's resolver asks a browser's
const MAP_SEGMENT_MAX = 64; // characters of one segment; a valid one has 35 at most
const MAP_MARK_EVERY = 256; // segments of one generated line between two marks, an empty one counted (lineIndex())
const MAP_MARK_SIZE = 7; // numbers of one mark
const MAP_UNMARKED_LINE_MAX = 16384; // segments of one line, empty ones counted, in a map without marks: each position reads its line whole
const MAP_WAIT_MS = 250; // what a report waits for its files

/** compiled file → its parsed map, the last used last */
const maps = new Map();
let mapsBytes = 0;
/** compiled files without a map this client reads */
const mapMisses = new Set();
/** compiled file → the load under way: one read per map at a time */
const mapLoads = new Map();
/** `file:line:column` → {to, code}, the last used last (siteOf()) */
const mapSites = new Map();

/** a base64 digit's value by its character code; -1 for any other character */
const VLQ_DIGITS = new Int8Array(128).fill(-1);
[...'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'].forEach((digit, value) => {
	VLQ_DIGITS[digit.charCodeAt(0)] = value;
});
/** the first five values of the segment segmentAt() read last, and where it ended */
const SEGMENT = new Int32Array(5);
let segmentEnd = 0;

/**
 * Reads the segment of `mappings` that starts at `from` into SEGMENT and
 * answers how many values it holds, `segmentEnd` at the separator behind it.
 * -1 for a malformed one: a character that is no digit, a value cut off or
 * past 31 bits, a segment longer than MAP_SEGMENT_MAX
 */
function segmentAt(mappings, from) {
	let count = 0;
	let value = 0;
	let shift = 0;
	let at = from;
	for (; at < mappings.length; at++) {
		const code = mappings.charCodeAt(at);
		// `,` ends a segment, `;` a generated line
		if (code === 44 || code === 59) {
			break;
		}
		const digit = code < 128 ? VLQ_DIGITS[code] : -1;
		if (digit === -1 || at - from >= MAP_SEGMENT_MAX || shift > 30) {
			return -1;
		}
		// the low five bits are the value's next ones, the least first
		value += (digit & 31) * 2 ** shift;
		// the sixth says the value goes on
		if ((digit & 32) !== 0) {
			shift += 5;
			continue;
		}
		// the lowest bit is the sign
		const size = Math.floor(value / 2);
		if (size > 0x7fffffff) {
			return -1;
		}
		// a sixth value has no place: a typed array drops what is written past its end
		SEGMENT[count] = value % 2 === 1 ? -size : size;
		count++;
		value = 0;
		shift = 0;
	}
	if (shift !== 0) {
		return -1;
	}
	segmentEnd = at;
	
	return count;
}

/**
 * What originalOf() reads `mappings` by. `lines`: where each generated line
 * starts, and the source, line and column the segments before it carried
 * there: four numbers a line, so one line is read alone. `marks`: the same
 * inside a line, before every MAP_MARK_EVERY-th of its segments, an empty
 * one between two commas counted as one: the line, the generated column
 * reached, where the segment starts, the source, line and column carried,
 * and whether the line named a source yet. A bundle written on one line is
 * so read from the mark before a position, not from the line's start.
 * `rising`: no generated column falls within its line. Only then does a
 * mark stand before every later column, so a map in another order has no
 * marks and its lines are read whole. null for such a map with a line of
 * more than MAP_UNMARKED_LINE_MAX segments, which every position in it
 * would cost; for a source, line or column carried past 31 bits, which
 * the index does not hold and no source has; and for a text with a
 * malformed segment: every value behind it would be wrong, and a frame
 * named at a wrong line is worse than one named where it ran
 */
function lineIndex(mappings) {
	const lines = [0, 0, 0, 0];
	const marks = [];
	let rising = true;
	let line = 0;
	let generated = 0;
	// the commas of the line so far: one fewer than its segments
	let commas = 0;
	let longest = 0;
	let named = 0;
	let source = 0;
	let sourceLine = 0;
	let sourceColumn = 0;
	let at = 0;
	while (at < mappings.length) {
		const code = mappings.charCodeAt(at);
		if (code === 59) {
			at++;
			lines.push(at, source, sourceLine, sourceColumn);
			longest = Math.max(longest, commas);
			line++;
			generated = 0;
			commas = 0;
			named = 0;
			continue;
		}
		if (code === 44) {
			at++;
			commas++;
			// counted by the comma, so a run of empty segments is marked as any other and read no further
			if (commas % MAP_MARK_EVERY === 0) {
				marks.push(line, generated, at, source, sourceLine, sourceColumn, named);
			}
			continue;
		}
		const count = segmentAt(mappings, at);
		if (count === -1) {
			return null;
		}
		generated += SEGMENT[0];
		// a column that falls, or one past what a mark holds
		rising = rising && SEGMENT[0] >= 0 && generated <= 0x7fffffff;
		// a segment of one value names no source and carries nothing
		if (count >= 4) {
			source += SEGMENT[1];
			sourceLine += SEGMENT[2];
			sourceColumn += SEGMENT[3];
			named = 1;
			// past 31 bits the index would hold another number than the one carried
			if (Math.abs(source) > 0x7fffffff || Math.abs(sourceLine) > 0x7fffffff || Math.abs(sourceColumn) > 0x7fffffff) {
				return null;
			}
		}
		at = segmentEnd;
	}
	if (rising === false && Math.max(longest, commas) >= MAP_UNMARKED_LINE_MAX) {
		return null;
	}
	
	return {lines: Int32Array.from(lines), marks: Int32Array.from(rising ? marks : []), rising};
}

/**
 * Where in `marks` the last mark of a generated line (counted from 0) at or
 * before a generated column starts; -1 where the line has none there
 */
function markBefore(marks, line, column) {
	let low = 0;
	let high = marks.length / MAP_MARK_SIZE;
	while (low < high) {
		const middle = (low + high) >>> 1;
		const at = middle * MAP_MARK_SIZE;
		if (marks[at] < line || (marks[at] === line && marks[at + 1] <= column)) {
			low = middle + 1;
		} else {
			high = middle;
		}
	}
	const last = (low - 1) * MAP_MARK_SIZE;
	
	return low > 0 && marks[last] === line ? last : -1;
}

/**
 * The source position of a generated one, both counted from 1 as a stack
 * writes them: {index, file, line, column}, by the last segment at or before
 * the column that names a source — the rule codesafe's own resolver reads a
 * browser's map by. null where the map says nothing about the position:
 * a line it does not have reads as one without a segment. Where the columns
 * only rise (lineIndex()) MAP_MARK_EVERY segments are read at most, however
 * long the line is
 */
function originalOf(map, line, column) {
	const at = (line - 1) * 4;
	const {mappings, lines, marks, rising} = map;
	const wanted = column - 1;
	let position = lines[at];
	let source = lines[at + 1];
	let sourceLine = lines[at + 2];
	let sourceColumn = lines[at + 3];
	// the generated column starts anew on every line
	let generated = 0;
	let found = -1;
	let foundLine = 0;
	let foundColumn = 0;
	// every segment before the mark stands at or before the column: the last that named a source is what the mark carries
	const mark = markBefore(marks, line - 1, wanted);
	if (mark !== -1) {
		generated = marks[mark + 1];
		position = marks[mark + 2];
		source = marks[mark + 3];
		sourceLine = marks[mark + 4];
		sourceColumn = marks[mark + 5];
		if (marks[mark + 6] === 1) {
			found = source;
			foundLine = sourceLine + 1;
			foundColumn = sourceColumn + 1;
		}
	}
	while (position < mappings.length) {
		const code = mappings.charCodeAt(position);
		if (code === 59) {
			break;
		}
		if (code === 44) {
			position++;
			continue;
		}
		const count = segmentAt(mappings, position);
		generated += SEGMENT[0];
		// where the columns only rise, no segment behind this one stands at or before the column
		if (rising && generated > wanted) {
			break;
		}
		if (count >= 4) {
			source += SEGMENT[1];
			sourceLine += SEGMENT[2];
			sourceColumn += SEGMENT[3];
			if (generated <= wanted) {
				found = source;
				foundLine = sourceLine + 1;
				foundColumn = sourceColumn + 1;
			}
		}
		position = segmentEnd;
	}
	const file = map.sources[found] ?? '';
	if (file === '' || foundLine < 1 || foundColumn < 1) {
		return null;
	}
	
	return {index: found, file, line: foundLine, column: foundColumn};
}

/**
 * A source as its map names it, as a report names it: the path on this
 * machine where the name is one (a relative name starts at the map's
 * folder), the name itself where it is a URL, a bundler's own scheme or a
 * path on another machine (NETWORK_PATH), which stays one on every system:
 * joined to a folder it would read as a file of this machine's
 */
function sourcePath(dir, name) {
	if (NETWORK_PATH.test(name)) {
		return name;
	}
	if (name.startsWith('file://')) {
		try {
			return fileURLToPath(name);
		} catch {
			return name;
		}
	}
	// a scheme has two characters at least: one is a drive's letter
	if (/^[a-z][a-z0-9+.-]+:/i.test(name)) {
		return name;
	}
	
	return resolve(dir, name);
}

/** the map file beside a compiled file, parsed for originalOf(); null when it is none this client reads */
async function readMap(file) {
	const path = `${file}.map`;
	const info = await stat(path);
	if (!info.isFile() || info.size > MAP_MAX_BYTES) {
		return null;
	}
	const text = await readFile(path, 'utf8');
	const map = JSON.parse(text);
	if (Number(map?.version) !== 3
		|| typeof map.mappings !== 'string'
		|| Array.isArray(map.sources) === false
		|| map.sections !== undefined) {
		return null;
	}
	const indexed = lineIndex(map.mappings);
	if (indexed === null) {
		return null;
	}
	// sourceRoot stands before every source's name, with one slash between
	let root = typeof map.sourceRoot === 'string' ? map.sourceRoot : '';
	if (root !== '' && root.endsWith('/') === false) {
		root += '/';
	}
	const dir = dirname(file);
	const contents = Array.isArray(map.sourcesContent) ? map.sourcesContent : [];
	
	return {
		sources: map.sources.map((name) => (typeof name === 'string' && name !== '' ? sourcePath(dir, root + name) : '')),
		contents: map.sources.map((name, index) => (typeof contents[index] === 'string' ? contents[index] : '')),
		mappings: map.mappings,
		...indexed,
		bytes: text.length,
	};
}

/**
 * The parsed map of a compiled file, or null. Kept once read, a miss too: a
 * file's map does not change while its process runs. Past MAPS_MAX maps or
 * MAPS_MAX_BYTES of text the one unused longest goes
 */
async function mapOf(file) {
	const known = maps.get(file);
	if (known !== undefined) {
		maps.delete(file);
		maps.set(file, known);
		
		return known;
	}
	if (mapMisses.has(file)) {
		return null;
	}
	let load = mapLoads.get(file);
	if (load === undefined) {
		load = readMap(file).catch(() => null).then((map) => {
			mapLoads.delete(file);
			if (map === null) {
				mapMisses.add(file);
				if (mapMisses.size > MAP_MISSES_MAX) {
					mapMisses.delete(mapMisses.values().next().value);
				}
				
				return null;
			}
			maps.set(file, map);
			mapsBytes += map.bytes;
			while (maps.size > MAPS_MAX || mapsBytes > MAPS_MAX_BYTES) {
				const [oldest, dropped] = maps.entries().next().value;
				maps.delete(oldest);
				mapsBytes -= dropped.bytes;
			}
			
			return map;
		});
		mapLoads.set(file, load);
	}
	
	return load;
}

/**
 * What its files say about a frame: `to`, its source position (null without
 * a map that knows it), and, where `withCode` asks, `code`, the lines around
 * it: the source's from the map, else from the source's own file, and the
 * frame's own file's where no map knows the frame. Kept per position, so a
 * frame that throws a thousand times is looked up once
 */
async function siteOf(frame, withCode) {
	const key = `${frame.file}:${frame.line}:${frame.column}`;
	let site = mapSites.get(key);
	if (site === undefined) {
		const map = mapsWanted() ? await mapOf(frame.file) : null;
		site = {to: map === null ? null : originalOf(map, frame.line, frame.column)};
	}
	if (withCode && site.code === undefined) {
		site.code = await codeOf(frame, site.to);
	}
	mapSites.delete(key);
	mapSites.set(key, site);
	if (mapSites.size > MAP_SITES_MAX) {
		mapSites.delete(mapSites.keys().next().value);
	}
	
	return site;
}

/** whether maps are read: the sourceMaps option, and sourceContext's answer where it is not set */
function mapsWanted() {
	return Boolean(config?.sourceMaps ?? config?.sourceContext);
}

/** the lines around a frame's source position `to`, or around the frame itself where `to` is null */
async function codeOf(frame, to) {
	if (to === null) {
		return readWindow(frame.file, frame.line);
	}
	const map = await mapOf(frame.file);
	const content = map?.contents[to.index] ?? '';
	if (content !== '') {
		return windowOf(content, to.line);
	}
	// the map carries no text: the source's own file, if it is one a frame may name
	if (isAbsolute(to.file) === false || NETWORK_PATH.test(to.file) || SOURCE_FILE.test(to.file) === false) {
		return null;
	}
	
	return readWindow(to.file, to.line);
}

/**
 * A stack with every frame a source map knows written at its source
 * position, the first MAP_FRAMES frames below the header: the position it
 * ran at is swapped for the source's inside the line, and kept behind it as
 * `[was x.js:812:15]` — the form codesafe's resolver gives a browser's
 * stack. null where no line changed
 */
async function sourceStack(stack, header) {
	if (typeof stack !== 'string' || mapsWanted() === false) {
		return null;
	}
	const cut = headerLength(stack, header);
	const lines = stack.slice(cut).split('\n');
	let asked = 0;
	let changed = false;
	for (let index = 0; index < lines.length && asked < MAP_FRAMES; index++) {
		const frame = frameOf(lines[index]);
		if (frame === null) {
			continue;
		}
		asked++;
		const {to} = await siteOf(frame, false);
		// the position stands in its line once, or swapping it would be a guess
		if (to === null || lines[index].split(frame.text).length !== 2) {
			continue;
		}
		const source = `${to.file}:${to.line}:${to.column}`;
		lines[index] = `${lines[index].replace(frame.text, () => source)} [was ${basename(frame.file)}:${frame.line}:${frame.column}]`;
		changed = true;
	}
	
	return changed ? stack.slice(0, cut) + lines.join('\n') : null;
}

/**
 * What the files on disk add to each event of a report, one entry per
 * reportException() site, each key only where something was found:
 * `backtrace` (sourceStack()); `file`, `line` and `compiledFile` where a map
 * knows the throw site and the event is named by it; `code`, the lines
 * around it, where sourceContext is on. Never throws
 */
async function located(sites) {
	const found = [];
	for (const {stack, header, frame, named} of sites) {
		const entry = {};
		try {
			const backtrace = await sourceStack(stack, header);
			if (backtrace !== null) {
				entry.backtrace = backtrace;
			}
			if (frame !== null) {
				const site = await siteOf(frame, Boolean(config?.sourceContext));
				if (site.to !== null && named) {
					entry.file = site.to.file;
					entry.line = site.to.line;
					// what the issue is grouped by: codesafe keeps the issue it had
					entry.compiledFile = frame.file;
				}
				if (site.code) {
					entry.code = site.code;
				}
			}
		} catch {
			// this event goes as it was read
		}
		found.push(entry);
	}
	
	return found;
}

/** a promise's answer, or null once it has taken `ms`: the work goes on and its answer is dropped */
async function within(pending, ms) {
	let timer = null;
	try {
		return await Promise.race([
			pending,
			new Promise((done) => {
				timer = setTimeout(done, ms, null);
			}),
		]);
	} finally {
		clearTimeout(timer);
	}
}

/** call-site stack, minus the Error line, this helper and the wrapper; capped at 2000 chars */
function callSite() {
	try {
		return String(new Error().stack ?? '')
			.split('\n').slice(3).join('\n').slice(0, 2000);
	} catch {
		return '';
	}
}

/** host + path of a request url — the grouping key for failed calls.
	Token-shaped segments are redacted, exactly as the browser client does it:
	they leak, and they also splinter grouping (every /orders/<uuid> would be
	its own issue). This value is stored as the row's `file`. */
function urlPath(url) {
	try {
		const parsed = new URL(url);
		return (parsed.host + parsed.pathname).replace(SCRUB_PATH, (match, slash, segment) =>
			looksSecret(segment) ? slash + '[redacted]' : match);
	} catch {
		return String(url).split('?')[0].slice(0, 200);
	}
}

/**
 * A path segment is a secret, not a slug, when it has no word structure and
 * carries the character mix a generated token does. A slug is words joined by
 * - or _, lower case, at most the odd year; a token is one long run of mixed
 * case and digits, a uuid, a JWT, or a long hex string. Erring towards
 * redaction on the ambiguous ones: a leaked reset token costs more than an
 * unreadable URI.
 *
 * A cache-busted STATIC ASSET is the exception, and not an ambiguous one. Every
 * bundler names its output after a content hash —
 * base_bf6051fdf10449dbde8945baf61cdf14.1785056998.js (a CMS group bundle),
 * main.<md5>.js (webpack), index-DkL9mQxZ8vB2nR4tY7wA.js (vite) — and each
 * trips a rule below on its 32-character or mixed-case run. Redacting them
 * protects nothing (the file is fetched with no credential and every CDN on
 * the way holds a copy) and costs the `file` field a JS error is read from:
 * ".../[redacted]" cannot say which bundle threw. A one-time credential in a
 * path is a bare segment (/invite/<token>, /reset-password/<jwt>); it does not
 * end in .js.
 */
const ASSET_PATH = /\.(?:js|mjs|cjs|jsx|ts|tsx|css|scss|less|map|wasm|woff2?|ttf|otf|eot|svg|png|jpe?g|gif|webp|avif|ico|bmp|mp3|mp4|webm|ogg|wav)$/i;
function looksSecret(segment) {
	// before the asset rule: a uuid and a bare hex run hold no dot, so only a
	// JWT could end in something that reads like an extension, and a JWT stays
	// a JWT
	if (/^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(segment)
		|| /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(segment)
		|| /^[0-9a-f]{24,}$/i.test(segment)) {
		return true;
	}
	if (ASSET_PATH.test(segment)) {
		return false;
	}
	if (segment.length < 24) {
		return false;
	}
	// the longest run between - _ and . : words keep it short, a token is one run
	let longest = 0;
	for (const run of segment.split(/[-_.]+/)) {
		longest = Math.max(longest, run.length);
	}
	const digits = /[0-9]/.test(segment);
	// one long mixed-case run with digits, or a very long single run
	return (digits && /[A-Z]/.test(segment) && longest >= 16)
		|| (digits && longest >= 32);
}

/**
 * A url truncated, sensitive query params and token-shaped path segments
 * redacted, the caller's own patterns applied. E-mail addresses and
 * usernames stay as written: codesafe masks and vaults them on arrival
 */
function scrub(value, max = 500) {
	value = String(value ?? '').slice(0, max);
	try {
		value = value.replace(SCRUB_PARAMS, '$1[redacted]');
		value = value.replace(SCRUB_PATH,
			(match, slash, segment) => looksSecret(segment) ? slash + '[redacted]' : match);
		for (const pattern of config?.scrub ?? []) {
			// force global — a plain /re/ would redact only the first match
			value = value.replace(pattern.global ? pattern : new RegExp(pattern.source, pattern.flags + 'g'), '[redacted]');
		}
	} catch {
		// scrubbing is best-effort
	}
	return value;
}

/** extra/request bags: secret-named keys dropped, past depth 6 cut; e-mail
	addresses and usernames stay as written — codesafe masks them and keeps
	the originals encrypted */
function scrubBag(bag, depth = 0) {
	try {
		if (bag === null || typeof bag !== 'object') {
			return bag;
		}
		if (depth >= 6) {
			return '[redacted]';
		}
		if (Array.isArray(bag)) {
			return bag.map((item) => scrubBag(item, depth + 1));
		}
		const out = {};
		for (const [key, value] of Object.entries(bag)) {
			if (SCRUB_KEYS.test(key)) {
				// dropped wholesale — even when the value is an object
				out[key] = '[redacted]';
			} else if (value !== null && typeof value === 'object') {
				out[key] = scrubBag(value, depth + 1);
			} else {
				out[key] = value;
			}
		}
		return out;
	} catch {
		// best-effort: an unreadable bag is dropped, never sent raw
		return null;
	}
}

/** CLI argv: --secret=x / "secret value" pairs dropped, e-mail addresses kept */
function scrubArgs(args) {
	const out = [];
	try {
		let removeNext = false;
		for (const arg of args ?? []) {
			const text = String(arg);
			if (removeNext) {
				out.push('[redacted]');
				removeNext = false;
				continue;
			}
			// --name=value, -n=value or name=value
			const pair = /^(--?)?([^=]+)=([\s\S]*)$/.exec(text);
			if (pair) {
				out.push(SCRUB_KEYS.test(pair[2])
					? (pair[1] || '') + pair[2] + '=[redacted]'
					: text);
				continue;
			}
			if (SCRUB_KEYS.test(text.replace(/^-+/, ''))) {
				// the name stays, the value that follows is dropped
				out.push(text);
				removeNext = true;
				continue;
			}
			out.push(text);
		}
	} catch {
		// best-effort — what was scrubbed so far still ships
	}
	return out;
}


// send timestamps of the rolling maxPerMinute window, oldest first
let sentTimes = [];

/** true while the rolling window has room; false drops the report */
function allowSend() {
	const now = Date.now();
	while (sentTimes.length > 0 && now - sentTimes[0] > 60000) {
		sentTimes.shift();
	}
	if (sentTimes.length >= config.maxPerMinute) {
		return false;
	}
	sentTimes.push(now);
	return true;
}

// separate rolling window for report404() access events, so a path scan
// cannot exhaust the error-report budget in allowSend()
let sent404Times = [];

/** true while the 404 rolling window has room; false drops the report */
function allow404() {
	const now = Date.now();
	while (sent404Times.length > 0 && now - sent404Times[0] > 60000) {
		sent404Times.shift();
	}
	if (sent404Times.length >= config.max404PerMinute) {
		return false;
	}
	sent404Times.push(now);
	return true;
}

/**
 * The tags option as the list codesafe reads: an array's strings, or one
 * string split on commas, semicolons and whitespace — trimmed, empties
 * dropped, at most 10 (codesafe's own cap per event)
 */
function normalizeTags(value) {
	const list = Array.isArray(value)
		? value
		: (typeof value === 'string' ? value.split(/[,;\s]+/) : []);
		
	return list
		.filter((tag) => typeof tag === 'string' || typeof tag === 'number')
		.map((tag) => String(tag).trim())
		.filter(Boolean)
		.slice(0, 10);
}

// the POSTs still on the wire — what flush() waits for
const inflight = new Set();

// The reports codesafe did not take (sender.md §4 rule 3, the PHP sender's
// rules): posted once and dropped, a codesafe deploy or outage would lose
// every report of those seconds. Only what codesafe certainly did not take is
// posted again (retryable()): once, retryDelayMs
// later, on an unref'd timer — a process that is done never waits for it.
// Refused again it is kept here, at most KEEP_MAX reports of at most
// KEEP_MAX_BYTES (the oldest go first), and for BACKOFF_MS nothing is posted —
// reports are kept, never a timeout each; a report codesafe answers 2xx takes
// one kept along. Kept in this process's memory only: an exit drops them
const KEEP_MAX = 10;
const KEEP_MAX_BYTES = 65536;
const BACKOFF_MS = 30000;
let kept = [];
let backoffUntil = 0;

// the failures before anything reached codesafe: no name, no route, no
// connection. A timeout is NOT one of them — the body may have gone out and
// been stored, and sent again it would be stored twice
const UNSENT = new Set(['ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'EHOSTUNREACH', 'ENETUNREACH',
	'UND_ERR_CONNECT_TIMEOUT']);
	
/**
 * Whether an answer says codesafe CERTAINLY did not take the report: the
 * connection never made (`error`, the fetch's failure), or 429/502/503/504 —
 * codesafe, or what stands in front of it, said "later". A 2xx is done, a
 * 4xx final, a timeout possibly stored
 */
export function retryable(status, error = null) {
	if (error) {
		return UNSENT.has(String(error?.cause?.code ?? error?.code ?? ''));
	}
	
	return [429, 502, 503, 504].includes(Number(status));
}

/** a send that never rejects, held in `inflight` until it settles */
function track(pending) {
	inflight.add(pending);
	const settled = () => inflight.delete(pending);
	pending.then(settled, settled);
	
	return pending;
}

/**
 * Resolves once every report and rollup POST already started has settled —
 * true — or after `timeoutMs` — false, whatever is still in flight. Never
 * rejects, sends nothing. It waits one turn of the event loop first, so a
 * report started by another listener of the SAME event (a host's crash
 * reporter runs before this client's observer) is counted.
 *
 * For a host whose own crash reporter owns the exit (handleUncaught: false):
 * await it before process.exit, or the exit cuts this client's crash report
 * mid-POST — Bugsnag's onUncaughtException, for one:
 *
 *   onUncaughtException: (error, event, logger) => {
 *       logger.error(error);
 *       flush(1500).finally(() => process.exit(1));
 *   }
 */
export async function flush(timeoutMs = 2000) {
	const deadline = Date.now() + Math.max(0, Number(timeoutMs) || 0);
	// one turn first: a report another listener of the same event starts now is counted
	await new Promise((resolve) => setImmediate(resolve));
	while (inflight.size > 0) {
		const left = deadline - Date.now();
		if (left <= 0) {
			return false;
		}
		let timer = null;
		// a report started while waiting joins the set: the loop waits for it too
		await Promise.race([
			Promise.allSettled([...inflight]),
			new Promise((resolve) => {
				timer = setTimeout(resolve, left);
			}),
		]);
		clearTimeout(timer);
	}
	
	return true;
}

/** a report on its way; `rateLimited` false when the caller already asked its own budget */
function send(payload, rateLimited = true) {
	return track(deliver([payload], rateLimited));
}

/** the most reports one POST carries: codesafe's ingest refuses a batch of more than 50 (max_batch) */
const BATCH_MAX = 50;

/** reports in one POST, BATCH_MAX at most — more go in several */
async function deliver(payloads, rateLimited) {
	try {
		if (rateLimited && !allowSend()) {
			return;
		}
		const environment = config.environment || process.env.NODE_ENV || '';
		// the tags on every report — indexed
		// server-side as one filter per tag; codesafe does the shape work
		// (lowercase, its pattern, its cap), this only lists them
		const tags = normalizeTags(config.tags);
		for (const payload of payloads) {
			payload.client = CLIENT;
			if (config.release) {
				payload.release = String(config.release).slice(0, 64);
			}
			if (environment) {
				payload.environment = String(environment).slice(0, 64);
			}
			if (tags.length > 0) {
				payload.tags = tags;
			}
		}
		
		for (let at = 0; at < payloads.length; at += BATCH_MAX) {
			await post(JSON.stringify(payloads.slice(at, at + BATCH_MAX)));
		}
	} catch {
		// reporting is best-effort
	}
}

/**
 * One report to codesafe, with the retry and the keeping above (retryable()):
 * held back while backing off, posted, posted once more a moment later when
 * codesafe certainly did not take it, kept when it did not take it again;
 * a 2xx takes the oldest kept report along
 */
async function post(body) {
	if (Date.now() < backoffUntil) {
		keep(body);
		return;
	}
	
	let answer = await ingest(body);
	if (retryable(answer.status, answer.error)) {
		// unref()ed: a process that has nothing else to do exits without the retry
		await new Promise((resolve) => setTimeout(resolve, Math.max(0, Number(config.retryDelayMs) || 0)).unref());
		answer = await ingest(body);
	}
	if (retryable(answer.status, answer.error)) {
		keep(body);
		backoffUntil = Date.now() + BACKOFF_MS;
		return;
	}
	
	if (answer.status >= 200 && answer.status < 300 && kept.length > 0) {
		const next = kept.shift();
		const again = await ingest(next);
		if (retryable(again.status, again.error)) {
			keep(next);
			backoffUntil = Date.now() + BACKOFF_MS;
		}
	}
}

/** one kept report — never a big one; past KEEP_MAX the oldest goes */
function keep(body) {
	if (body.length > KEEP_MAX_BYTES) {
		return;
	}
	kept.push(body);
	if (kept.length > KEEP_MAX) {
		kept = kept.slice(-KEEP_MAX);
	}
}

/** the POST itself: the answer's status, or the failure that kept it from coming */
async function ingest(body) {
	try {
		const response = await fetch(config.url + '/api/v1/ingest', {
			method: 'POST',
			headers: {
				'Content-Type': 'application/json',
				'X-Codesafe-Key': config.key,
				'X-Console-Key': config.key, // the name an instance older than the rename reads
			},
			body,
			// NEVER follow a redirect: fetch would re-send the key headers and the
			// body to whatever host the Location names — a misconfigured proxy,
			// a hijacked DNS name or an http→https hop on another host would be
			// handed the project's secret with every report. A 3xx is a failed
			// send, like any other answer that is not the ingest's
			redirect: 'manual',
			signal: AbortSignal.timeout(config.timeoutMs),
		});
		await heard(response);
		
		return {status: Number(response?.status) || 0, error: null};
	} catch (error) {
		return {status: 0, error};
	}
}
