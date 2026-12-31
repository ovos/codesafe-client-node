/**
 * Type declarations of codesafe-client.mjs, the ovos codesafe client for Node.js.
 * The module's own header says at length what each option and call does.
 */

/** The kinds reportRefusal() takes; any other is dropped without a report. */
export type SecurityKind =
	| 'auth_failure'
	| 'auth_success'
	| 'csrf_reject'
	| 'permission_denied'
	| 'rate_limited'
	| 'validation_refused'
	| 'privileged_action'
	| 'account_created'
	| 'password_reset'
	| 'shield_observe'
	| 'shield_block'
	| 'shield_rate'
	| 'shield_landed'
	| 'shield_hold';

/** How the process is entered, for a report that carries no request. */
export type Entry = 'web' | 'worker' | 'cli';

/** The switches init()'s `features` may name for codesafe's project list. */
export type Feature =
	| 'errors'
	| 'not_found'
	| 'rollups'
	| 'security'
	| 'inventory'
	| 'auto_update'
	| 'files'
	| 'entry_watch'
	| 'shield_detect'
	| 'shield_enforce'
	| 'js';

/**
 * What a report carries beside its message. The named keys become searchable fields in codesafe,
 * every other key stays in the report's extra data; `server` there is the server the report is from, the
 * machine's host name unless it is given. A key named like a secret is redacted.
 */
export type ReportExtra = {
	host?: string | null;
	/** the request's url; its secrets are redacted before it is sent */
	uri?: string | null;
	method?: string | null;
	/** the status the request ended with */
	status?: number | string | null;
	ip?: string | null;
	ua?: string | null;
	sessionId?: string | null;
	userId?: string | number | null;
	traceId?: string | null;
	referer?: string | null;
	/** the request's data for a replay: contentType, headers, body */
	request?: object | null;
	/** the route pattern the app matched ('/users/:id'), null for a router miss; never the url */
	route?: string | null;
	/** tags of this report, beside init()'s */
	tags?: string[] | string | null;
	[key: string]: any;
};

/** What contextFromRequest() reads off a request. */
export type RequestContext = {
	method?: string;
	uri?: string;
	status?: number;
	route?: string | null;
	ip?: string;
	ua?: string;
	referer?: string;
	traceId?: string;
	request?: Record<string, unknown>;
};

/**
 * A request as node:http, Express and Koa's ctx.req hand it. Only what the client reads, each part
 * optional: any of them passes.
 */
export interface RequestLike {
	method?: string | undefined;
	url?: string | undefined;
	/** the url as it came, where a router shortened `url` */
	originalUrl?: string | undefined;
	headers?: object | undefined;
	socket?: {remoteAddress?: string | undefined} | null | undefined;
	/** what a body parser left, for a replay */
	body?: unknown;
	/** the response, where the framework attaches it (Express) */
	res?: ResponseLike | null | undefined;
}

/** A response as node:http, Express and Koa's ctx.res hand it. */
export interface ResponseLike {
	statusCode?: number | undefined;
	getHeader?(name: string): unknown;
}

/** init()'s options. Without `url` and `key` the client stays off and every call does nothing. */
export interface InitOptions {
	/** the codesafe instance's base url */
	url?: string | undefined;
	/** the project's API key, a secret */
	key?: string | undefined;
	/** the least severe priority that is still reported, 0 to 7. Default 4. */
	logLevel?: number;
	/** how long one report may take, in ms. Default 1000. */
	timeoutMs?: number;
	/** the wait before the one retry of a report codesafe did not take, in ms. Default 1000. */
	retryDelayMs?: number;
	/** the deploy's label: a git sha or a version */
	release?: string | undefined;
	/** the deployment stage. Default: NODE_ENV when a report is sent. */
	environment?: string | undefined;
	/** tags on every report: a list, or one text split on commas and blanks */
	tags?: string[] | string;
	/** Default 'web'. A report that carries a request is `web` whatever this says. */
	entry?: Entry;
	/** more context for every report, asked when one is built */
	context?: (() => ReportExtra) | null;
	/** tag a failed fetch() with its request and the stack of its call. Default true. */
	instrumentFetch?: boolean;
	/** report an unhandled AbortError. Default true. */
	reportAborts?: boolean;
	/** patterns whose matches are removed from every url, beside the built-in redaction */
	scrub?: RegExp[] | null;
	/** attach the source lines around an error's top frame. Default true. */
	sourceContext?: boolean;
	/**
	 * Read the source map a build wrote beside a compiled file (`x.js.map` beside `x.js`) and report a
	 * frame at its source's file, line and column. Unset or null: as `sourceContext`. No map is fetched.
	 */
	sourceMaps?: boolean | null;
	/** register the client's uncaughtException handler, which exits the process. Default true. */
	handleUncaught?: boolean;
	/** register the client's unhandledRejection handler. Default true. */
	handleRejections?: boolean;
	/**
	 * From how many ms on an event loop that stood still is reported, with the requests open then.
	 * Default 2000, 500 at least; 0 or false for no watch.
	 */
	stallMs?: number | false;
	/**
	 * The deployable's name where one project's application is several, each with a lock file of its
	 * own: codesafe keeps its package list beside the others'. Lower-case letters, digits, `-` and `_`,
	 * 32 at most; anything else is made to fit (serviceName()). Default '': none named.
	 */
	service?: string;
	/** error reports a minute at most. Default 60. */
	maxPerMinute?: number;
	/** report404() events a minute at most. Default 30. */
	max404PerMinute?: number;
	/** reportRefusal() events a minute at most; `auth_success` and the two account kinds are counted apart. Default 60. */
	maxSecurityPerMinute?: number;
	/** reportRefusal('auth_success') events a minute at most: a wave of failed logins cannot spend them. Default 20. */
	maxAuthSuccessPerMinute?: number;
	/** reportRefusal('account_created') and ('password_reset') events a minute at most, a budget of their own. Default 60. */
	maxAccountsPerMinute?: number;
	/** the Shield's own reports a minute at most. Default 60. */
	maxShieldPerMinute?: number;
	/** send per-minute traffic counters, fed by observeRequest(). Default false. */
	rollups?: boolean;
	/** say which switches are on, shortly after init() and then daily. Default true. */
	hello?: boolean;
	/** report the installed npm packages for the CVE sensor. Default true. */
	inventory?: boolean;
	/** the lock file, where it is not beside the nearest package.json */
	inventoryFile?: string;
	/** switches only the app knows, for codesafe's project list */
	features?: Partial<Record<Feature, boolean>> | null;
	/** more counters for a minute's rollup: the Shield kernel's hits(minute) */
	rollupExtra?: ((minute: number) => Record<string, number>) | null;
	/** handed the ruleset version an answer of codesafe names: the Shield kernel's nudge(version) */
	shieldNudge?: ((version: string) => unknown) | null;
	/** the proxies in front of the app, as addresses or CIDRs. Empty: no header changes a request's ip. */
	trustedProxies?: string[];
}

/** announceRelease()'s options. */
export interface ReleaseOptions {
	/** when it shipped: epoch seconds or milliseconds, or ISO 8601 */
	at?: number | string | null;
	/** the commit or tag */
	ref?: string;
	/** what announces it. Default 'node-client'. */
	source?: string;
	/** Default: init()'s, else NODE_ENV. */
	environment?: string;
}

/** One finished response, as observeRequest() counts it. */
export interface RequestObservation {
	status: number;
	method: string;
	/** the route pattern the router matched ('/users/:id'), null when none did. Never the request's url. */
	route: string | null;
	/** whether a user is signed in; left out where the request never touched the sign-in */
	authed?: boolean | null;
	/** the request's wall time in ms */
	durationMs?: number;
	/** the response's Content-Type: a text/event-stream response adds no duration */
	contentType?: string;
}

/** reportRefused()'s options. */
export interface RefusedOptions {
	/** the request's url as it came, where a router changed request.url */
	url?: string | null;
	/** the route pattern the app matched, as observeRequest() takes it */
	route?: string | null;
}

/** koaRefusals()'s and expressRefusals()'s options. */
export interface RefusalsOptions {
	/**
	 * The signed-in account's id, asked of ctx (Koa) or req (Express) once the answer is done;
	 * null, undefined, false or '' where nobody is signed in.
	 */
	user?: ((host: any) => string | number | false | null | undefined) | null;
}

/** One installed package of the inventory. */
export interface InventoryItem {
	type: 'package';
	slug: string;
	package: string;
	version: string;
}

/** The inventory report: the installed npm packages and the Node version. */
export interface InventoryPayload {
	platform: 'npm';
	node: string;
	items: InventoryItem[];
}

/** What the client says of itself to codesafe. */
export interface HelloPayload {
	v: 1;
	client: string;
	platform: 'node';
	features: Partial<Record<Feature, boolean>>;
}

/** The kinds reportRefusal() takes. */
export const SECURITY_KINDS: SecurityKind[];

/** The client's name and version as codesafe shows it: `node-client/<date>.<n>`. */
export const CLIENT: string;

/** The refusals reportRefused() hands over a minute at most. */
export const REFUSED_PER_MINUTE: number;

/** How long the same request refused the same user is not reported again, in ms. */
export const REFUSED_AGAIN_MS: number;

/** Configures the client. Without a url and a key it stays off. */
export function init(options: InitOptions): void;

/**
 * Reports an error with its chain of causes. `priority` 0 to 7, default 3; one less severe than
 * init()'s `logLevel` is not sent. An error whose own `type` is `request.aborted`, a caller who hung up
 * amid the body, is taken at 6 (INFO) at most. Never throws.
 */
export function captureException(error: unknown, extra?: ReportExtra, priority?: number): Promise<void>;

/**
 * Reports a message. `priority` 0 to 7, default 5: under init()'s default `logLevel` of 4 a message
 * at the default priority is not sent.
 */
export function captureMessage(message: string, priority?: number, extra?: ReportExtra): Promise<void>;

/** Reports a request that matched no route, as an access event and not an error. */
export function report404(path: string, extra?: ReportExtra): Promise<void>;

/**
 * Reports a refusal the app made on purpose as a security event. `priority` 0 to 7 names a more
 * severe one than the kind's own; a less severe one is ignored. `account_created` is for a sign-up a
 * person completed and `password_reset` for a reset that went through, each with the account as
 * `userId`: never for accounts an import or an administrator creates.
 */
export function reportRefusal(kind: SecurityKind, message?: string, extra?: ReportExtra, priority?: number | null): Promise<void>;

/**
 * Reports a 403 the app answered a signed-in user, by the request it refused. Whether a report
 * was handed over. Never throws.
 */
export function reportRefused(
	request: RequestLike | null | undefined,
	response: ResponseLike | null | undefined,
	userId: string | number | null | undefined,
	options?: RefusedOptions,
): boolean;

/** reportRefused() as a Koa middleware, mounted before the app's own. */
export function koaRefusals(options?: RefusalsOptions): (ctx: any, next: () => Promise<any>) => Promise<any>;

/** reportRefused() as an Express or connect middleware. */
export function expressRefusals(options?: RefusalsOptions): (req: any, res: any, next: (error?: any) => void) => void;

/**
 * Notes a request as open until its answer is done, for the report of an event loop that stood still.
 * koaRefusals() and expressRefusals() call it, and koaRequests() and expressRequests() for a host that
 * mounts neither. `body` gives the parsed body when it is asked, for a GraphQL operation's name.
 * Never throws.
 */
export function requestOpened(
	request: RequestLike | null | undefined,
	response: ResponseLike | null | undefined,
	body?: () => unknown,
): void;

/** requestOpened() as a Koa middleware, for a host that mounts no koaRefusals(). Mount it before the app's own. */
export function koaRequests(): (ctx: any, next: () => Promise<any>) => Promise<any>;

/** The same for Express and connect. */
export function expressRequests(): (req: any, res: any, next: (error?: any) => void) => void;

/**
 * One look of the watch on the event loop: how late it comes is how long the loop stood still. The
 * watch's own timer calls it. `now` is on performance.now()'s clock. Never throws.
 */
export function stallCheck(now?: number): void;

/** Counts one finished response into the minute's traffic counters. Does nothing without init()'s `rollups`. */
export function observeRequest(info: RequestObservation): void;

/**
 * Counts one login into the minute's traffic counters: `true` for one that worked, `false` for one the app
 * refused. Two numbers a minute, no account and no address. Call it once per attempt, where the app decides.
 * Does nothing without init()'s `rollups`, and for anything but true or false. Never throws.
 */
export function observeLogin(ok: boolean): void;

/** Tells codesafe a release shipped. `release` defaults to init()'s. Whether codesafe accepted it. */
export function announceRelease(release?: string, options?: ReleaseOptions): Promise<boolean>;

/**
 * The searchable fields of a request, for a report's `extra`. `response` gives the status where
 * it is known; `route` is the pattern the app matched, null for a router miss.
 */
export function contextFromRequest(
	request: RequestLike | null | undefined,
	response?: ResponseLike | null,
	route?: string | null,
): RequestContext;

/**
 * The visitor's address: the socket's peer, or what a trusted proxy says of it. `trustedProxies`
 * defaults to init()'s.
 */
export function clientAddress(request: RequestLike | null | undefined, trustedProxies?: string[]): string;

/** A name with all but every fourth character starred; an e-mail address keeps its domain. */
export function maskName(value: unknown): string;

/** A login name for a report's message: an e-mail address as typed, any other name masked. */
export function proseName(name: unknown): string;

/**
 * Resolves true once every report already started has settled, false after `timeoutMs`
 * (default 2000). Never rejects.
 */
export function flush(timeoutMs?: number): Promise<boolean>;

/** Whether an answer says codesafe certainly did not take a report. */
export function retryable(status: number, error?: unknown): boolean;

/** What the client says of itself; null before init(). */
export function helloPayload(): HelloPayload | null;

/** Sends the hello. The status codesafe answered, 0 where it was not reached. */
export function sayHello(): Promise<number>;

/** Sends the inventory. The status codesafe answered, 0 where nothing was sent. */
export function sendInventory(): Promise<number>;

/** The inventory report of a parsed package-lock.json; null where `lock` is none. */
export function inventoryPayload(lock: unknown, nodeVersion?: string): InventoryPayload | null;

/** The inventory report of the lock file at `path`; null where it cannot be read. */
export function inventoryPayloadFromFile(
	path: string,
	nodeVersion?: string,
	member?: string | null,
): Promise<InventoryPayload | null>;

/** What to report and the stamp that tells a changed lock; null where there is nothing to say. */
export function inventoryReport(
	start?: string,
	file?: string,
	nodeVersion?: string,
): Promise<{payload: InventoryPayload; stamp: string} | null>;

/** The package-lock.json of the nearest package.json at or above `start`, or `file`; null without one. */
export function inventoryLockPath(start?: string, file?: string): string | null;

/** The lock files read, in order. */
export function inventorySourcePaths(start?: string, file?: string): string[];

/** Whether a lock with this stamp is to be sent now. */
export function inventoryDue(stamp: string, now?: number): boolean;

/** The wait until the next inventory after an answer, in ms. */
export function inventoryDelay(status: number): number;

/**
 * init()'s `service` as codesafe takes it: lower case, anything outside letters, digits, `-` and `_` a
 * dash, 32 at most; '' when none is named. Default: the name init() was given.
 */
export function serviceName(value?: unknown): string;

/** The patterns given as init()'s `scrub`, as the Shield kernel reads them. */
export function ownPatterns(): {texts: RegExp[]};
