/**
 * A host in TypeScript, as an ES module: what the README shows, and a call of everything else a
 * host or an adapter reaches. Compiled and never run (`npm run test:types`); a line here that
 * does not compile is a declaration that does not fit a host.
 */
import * as codesafe from '@ovos-media/codesafe-client';
import type {InitOptions, ReportExtra, RequestContext, SecurityKind} from '@ovos-media/codesafe-client';
import {
	Armed, Consent, Facts, Kernel, Store, Verdict,
	armedNow, expressShield, expressShieldLater, koaShield, koaShieldLater, shieldAgain, socketShield,
} from '@ovos-media/codesafe-client/shield';
import type {KernelOptions, Offer, PullResult, ShieldKind, ShieldOptions, ShieldReport} from '@ovos-media/codesafe-client/shield';
import {Wordpress, wordpress} from '@ovos-media/codesafe-client/shield-wordpress';

/** the parts of a host this file needs: neither Node's nor a framework's types are installed for it */
interface User {
	id: number;
	isStaff: boolean;
}
interface Request {
	method: string;
	url: string;
	headers: Record<string, string | string[] | undefined>;
	socket: {remoteAddress?: string};
	user?: User;
}
interface Context {
	req: Request;
	path: string;
	status: number;
	state: {user?: User};
}
/** `use` as Koa and as Express type theirs */
declare const koa: {use(middleware: (ctx: Context, next: () => Promise<unknown>) => unknown): void};
declare const express: {use(middleware: (req: Request, res: object, next: (error?: unknown) => void) => unknown): void};
declare const env: Record<string, string | undefined>;
declare const ctx: Context;
declare const req: Request;
declare const failure: unknown;
/** holds for the very type alone: an annotation would let `any` pass */
type Same<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
declare function same<A, B>(holds: Same<A, B>): void;

// the client
const options: InitOptions = {
	url: env.CODESAFE_URL,
	key: env.CODESAFE_KEY,
	release: env.RELEASE,
	entry: 'worker',
	tags: ['shop', 'eu'],
	scrub: [/secret-\w+/g],
	features: {auto_update: false},
	trustedProxies: ['10.0.0.0/8'],
	context: () => ({userId: 7, tenant: 'a'}),
};
codesafe.init(options);
const context: RequestContext = codesafe.contextFromRequest(req);
const extra: ReportExtra = {...context, userId: ctx.state.user?.id, tenant: 'a'};
const loose: Record<string, unknown> = {tenant: 'a'};
const sent: Promise<void> = codesafe.captureException(failure, extra);
void codesafe.captureException(failure, loose, 2);
void codesafe.captureMessage('the queue is empty', 3);
void codesafe.report404(ctx.path, codesafe.contextFromRequest(ctx.req, null, null));
const kind: SecurityKind = 'auth_failure';
void codesafe.reportRefusal(kind, `login failed for ${codesafe.proseName('bob')}`, context, 4);
const refused: boolean = codesafe.reportRefused(req, {statusCode: 403}, 7, {route: '/users/:id'});
codesafe.observeRequest({status: ctx.status, method: req.method, route: null, durationMs: 12});
codesafe.observeLogin(ctx.status === 200);
void codesafe.reportRefusal('account_created', 'a sign-up was completed', context);
codesafe.init({maxAccountsPerMinute: 30});
const released: Promise<boolean> = codesafe.announceRelease('1.2.3', {ref: 'abc123', source: 'ci'});
const flushed: Promise<boolean> = codesafe.flush(1500);
const address: string = codesafe.clientAddress(req, ['10.0.0.0/8']);
const kinds: SecurityKind[] = codesafe.SECURITY_KINDS;
koa.use(codesafe.koaRefusals({user: (host: Context) => host.state.user?.id}));
express.use(codesafe.expressRefusals({user: (host: Request) => host.user?.id}));
// the watch on the event loop, for a host that mounts neither of the two above
koa.use(codesafe.koaRequests());
express.use(codesafe.expressRequests());
const looked: void = codesafe.stallCheck();
const deployable: string = codesafe.serviceName('Upload Service');

// the Shield
const kernelOptions: KernelOptions = {
	url: env.CODESAFE_URL,
	key: env.CODESAFE_KEY,
	store: new Store('/var/cache/app/shield.json'),
	report: (reported: ShieldKind, message: string, report: ShieldReport) => codesafe.reportRefusal(reported, message, report),
	log: (line) => void line,
	platforms: [wordpress],
	own: () => codesafe.ownPatterns(),
};
const kernel = new Kernel(kernelOptions);
const consent = () => new Consent({detect: true, enforce: env.SHIELD_ENFORCE === 'yes'});
const shieldOptions: ShieldOptions = {
	consent,
	ip: (host: Context) => codesafe.clientAddress(host.req),
	authed: (host: Context) => host.state.user !== undefined,
	staff: (host: Context) => host.state.user?.isStaff,
	user: (host: Context) => host.state.user?.id,
	can: (host: Context, capability) => (host.state.user ? capability === 'read' : null),
	roles: ['admin', 'owner'],
	later: true,
	credential: (host: Context) => host.req.headers.authorization !== undefined,
	options: {[Wordpress.OPTION_REST_PREFIX]: 'wp-json'},
};
koa.use(koaShield(kernel, shieldOptions));
koa.use(koaShieldLater({authed: (host: Context) => host.state.user !== undefined}));
express.use(expressShield(kernel, {consent: new Consent({detect: true})}));
express.use(expressShieldLater({staff: (host: Request) => host.user?.isStaff}));
kernel.schedule(consent);

// the second look, where the app knows the caller
koa.use(async (host, next) => {
	if (await shieldAgain(host, {authed: true, staff: false, user: 7})) {
		return;
	}
	armedNow()?.statement('select 1');
	armedNow()?.user(Armed.ROLE_RAISED);
	await next();
});
koa.use((host, next) => shieldAgain(host, {authed: true}, next));
const ran = shieldAgain(ctx, null, () => 1);
const refusedAgain = shieldAgain(ctx, {authed: true});
same<typeof ran, number | undefined | Promise<number | undefined>>(true);
same<typeof refusedAgain, boolean | Promise<boolean>>(true);

// WebSocket connections, and what the process holds
const sockets = socketShield(kernel, {
	consent,
	path: '/graphql',
	ip: (req: Request) => req.headers['x-real-ip'] as string | undefined,
	close: (req) => req.socket.destroy(),
});
const refusedSocket: boolean = sockets.upgrade({}) || sockets.caller({}, {authed: true, user: 7}) || sockets.message({}, {query: '{a}'});
const holds = kernel.standing();
same<typeof holds.state, 'held' | 'blocking-only' | 'none' | 'unreadable'>(true);
const quiet: boolean = refusedSocket || holds.state === Kernel.HOLDS_NONE || holds.rules + holds.pulled_at === 0;
same<typeof quiet, boolean>(true);
const machine: string = Kernel.serverName();
same<typeof machine, string>(true);

// the kernel's hits in the client's rollups, and codesafe's word of a new ruleset
codesafe.init({
	url: env.CODESAFE_URL,
	key: env.CODESAFE_KEY,
	rollups: true,
	service: 'upload',
	stallMs: 500,
	sourceMaps: false,
	rollupExtra: (minute) => kernel.hits(minute),
	shieldNudge: (version) => kernel.nudge(version),
});
const pulled: Promise<PullResult> = kernel.pull(consent());

// an adapter for another framework
const facts = new Facts({
	method: req.method,
	uri: req.url,
	ip: Facts.address(req.socket.remoteAddress),
	headers: req.headers,
	authed: req.user !== undefined,
	user: req.user?.id,
	staff: req.user?.isStaff ?? null,
	body: Facts.bodyReader('application/json', {a: 1}, null),
	platforms: kernel.platforms,
});
const verdict: Verdict = kernel.handle(facts, consent());
if (verdict.isBlock()) {
	const status: 200 | 403 | 429 = verdict.status();
	const rule: number | undefined = verdict.rule?.id;
	void [status, rule, verdict.retryAfter];
}
const armed = kernel.arm(facts, consent(), verdict);
if (armed !== null) {
	const held: Promise<Verdict | null> | null = kernel.hold(armed, facts, consent());
	armed.fetched('https://internal.example/');
	void [held, kernel.landed(armed, facts)];
}

// the refusals a site keeps for a person to confirm
kernel.vouch('session-token');
const open: Offer[] = kernel.offersFor('session-token');
for (const offer of open) {
	kernel.stepBack(offer.rule, offer.at, facts);
	kernel.dismiss(offer.rule, null, offer.key);
}
void [sent, refused, released, flushed, address, kinds, pulled];

// what a call answers
same<ReturnType<typeof codesafe.flush>, Promise<boolean>>(true);
same<ReturnType<typeof codesafe.clientAddress>, string>(true);
same<ReturnType<typeof codesafe.contextFromRequest>, RequestContext>(true);
same<ReturnType<typeof codesafe.reportRefused>, boolean>(true);
same<ReturnType<Kernel['pull']>, Promise<PullResult>>(true);
same<ReturnType<Kernel['handle']>, Verdict>(true);
same<ReturnType<Kernel['hits']>, Record<string, number>>(true);
same<ReturnType<Kernel['arm']>, Armed | null>(true);
same<ReturnType<Kernel['hold']>, Promise<Verdict | null> | null>(true);
same<ReturnType<Verdict['status']>, 200 | 403 | 429>(true);
same<ReturnType<typeof armedNow>, Armed | null>(true);
same<ReturnType<typeof koaShield>, ReturnType<typeof koaShieldLater>>(true);
