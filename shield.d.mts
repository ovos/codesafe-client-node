/**
 * Type declarations of shield.mjs, the ovos codesafe Shield kernel for Node.js.
 *
 * Declared is what a host or an adapter calls: the Kernel, its Store and Consent, the Facts an
 * adapter builds, the Verdict it gets back, an armed request's witnesses, the Koa and Express
 * middlewares. The kernel's own steps (how it matches, weighs and decodes a request) are not
 * declared: they are the kernel's and move with it. The module's own header says what each does.
 */

/** The kinds the kernel hands its reports over under. */
export type ShieldKind = 'shield_observe' | 'shield_block' | 'shield_rate' | 'shield_landed' | 'shield_hold';

/** What a judged request comes to. */
export type Outcome = 'pass' | 'observe' | 'block';

/** What Kernel's pull() answers. */
export type PullResult = 'off' | 'skipped' | 'locked' | 'fresh' | 'unchanged' | 'refused' | 'failed';

/** The witnesses of an armed request. */
export type Witness = 'database' | 'fetch' | 'users' | 'content' | 'time' | 'inside';

/** What the users witness takes: a change of the app's users or of its sign-up. */
export type UserWord = 'admin_created' | 'role_raised' | 'registration_opened' | 'default_role_raised';

/** A rule as codesafe serves it. Only its id and mode are on every rule. */
export type Rule = {
	id: number;
	mode: string;
	/** none for a match rule, else `rate`, `vpatch` or `threat` */
	kind?: string;
	[key: string]: any;
};

/**
 * What a report of the kernel says beside its message. The request's method, uri, ua and ip are
 * in the keys the client makes searchable; `matched` and `uri` are the request's own text.
 */
export type ShieldReport = {
	rule?: number;
	mode?: string;
	matched?: string;
	reason?: string;
	tags?: string[];
	method?: string;
	uri?: string;
	ua?: string;
	ip?: string;
	authed?: boolean;
	/** the status the site answered, where a middleware handed the report over */
	status?: number;
	traceId?: string;
	[key: string]: any;
};

/** A platform module, as isPlatform() takes one: shield-wordpress.mjs's `wordpress`. */
export interface Platform {
	name(): string;
	targets(...args: any[]): any;
	values(...args: any[]): any;
	decodes(...args: any[]): any;
	decode(...args: any[]): any;
	subRequests(...args: any[]): any;
	reaches(...args: any[]): any;
	overflows(...args: any[]): any;
	jsonType(...args: any[]): any;
	appMethod(...args: any[]): any;
}

/** The three switches of a Consent. Each counts only as `true`. */
export interface Switches {
	/** judge and report */
	detect?: boolean;
	/** refuse where a rule is set to block */
	enforce?: boolean;
	/** nothing, and no network */
	kill?: boolean;
}

/** The Kernel's options. */
export interface KernelOptions {
	/** the codesafe instance's base url */
	url: string | undefined;
	/** the project's API key, a secret */
	key: string | undefined;
	/** where the ruleset is kept between restarts */
	store: Store;
	/** the pull's transport, for a Node without fetch(). Default: fetch(). */
	http?: ((
		url: string,
		headers: Record<string, string>,
		timeoutMs: number,
	) => Promise<{status: number; headers: object; body: string}>) | null;
	/** the host's sender: the client's reportRefusal() */
	report?: ((kind: ShieldKind, message: string, extra: ShieldReport) => unknown) | null;
	log?: ((line: string) => unknown) | null;
	/** seconds between two pulls. Default Kernel.INTERVAL. */
	interval?: number;
	/** the age of the last good pull, in seconds, past which only the blocking rules are kept. Default Kernel.CEILING. */
	ceiling?: number;
	/** how long a pull may take, in ms. Default Kernel.TIMEOUT_MS. */
	timeoutMs?: number;
	/** the platform modules loaded; anything else in the list is ignored and logged */
	platforms?: Platform[];
	/** the key the stored ruleset is sealed under. Default: derived from the API key. */
	sealKey?: string | null;
	/** whether the host tells who is signed in, for a kernel that pulls before its middleware is built */
	callerTold?: boolean | null;
	/** the transport of a held request's question. Default: fetch(). */
	ask?: ((
		url: string,
		headers: Record<string, string>,
		body: string,
		timeoutMs: number,
	) => Promise<{status: number; body: string}>) | null;
	/** the patterns the site added to its sender, read when a question is written. Default: the client's `scrub`. */
	own?: (() => {names?: RegExp[]; texts?: RegExp[]}) | null;
}

/** The caller a request stands as until its handler signs one in. */
export interface Standing {
	authed?: boolean;
	can?: ((capability: string) => boolean | null | undefined) | null;
	nonce?: ((action: string, value: string) => boolean | null | undefined) | null;
	session?: boolean | null;
	staff?: boolean | null;
}

/** What an adapter tells the kernel of one request. Every part has a default. */
export interface FactsOptions {
	/** Default 'GET'. */
	method?: string;
	/** the request's uri as received, undecoded. Default '/'. */
	uri?: string;
	ua?: string;
	/** the visitor's address; anything that is no address is kept as none */
	ip?: string;
	/** whether a user is signed in. Only `true` says so. */
	authed?: boolean;
	/** the signed-in user's id; a boolean is never one */
	user?: string | number | boolean | null;
	/** a lazy reader of the body: [the bytes, whether they were capped]. See Facts.bodyReader(). */
	body?: ((limit?: number) => [string, boolean]) | null;
	query?: object;
	/** the parsed form, or a reader of it: [the fields, the cut] */
	form?: object | ((limit: number) => [object, boolean | object]);
	/** the parsed JSON document; left out, the body as sent is read as JSON where it parses */
	json?: unknown;
	cookies?: object;
	/** by lowercase name */
	headers?: object;
	/** field => the upload's client name or names */
	files?: object;
	/** whether the signed-in user has a capability; null where the host cannot say */
	can?: ((capability: string) => boolean | null | undefined) | null;
	/** whether a nonce holds for an action; null where the host cannot say */
	nonce?: ((action: string, value: string) => boolean | null | undefined) | null;
	/** false where the host cannot tell who the caller is: what depends on the caller then only observes. Default true. */
	callerKnown?: boolean;
	/** whether the host's HTML filter would change a value; null where it cannot say */
	kses?: ((value: string) => boolean | null | undefined) | null;
	/** field => the upload's path or handle, nested as `files` */
	uploads?: object;
	/** an upload's bytes, or its length where it is longer than `max`; null where it cannot be read */
	fileReader?: ((path: string, max: number, head?: boolean) => string | Uint8Array | number | null) | null;
	/** true where the body is JSON the host did not hand over parsed */
	jsonUnread?: boolean;
	/** the kernel's platform modules: `kernel.platforms` */
	platforms?: Platform[];
	/** what a platform module reads of the host, by the module's own key */
	options?: object;
	/** the host's request bag, where it has one */
	request?: object | null;
	/** the body as sent, or a function answering it */
	raw?: string | Uint8Array | (() => string | Uint8Array | null | undefined) | null;
	/** the script the server says runs; a Node host has none */
	serverScript?: string;
	standing?: Standing | null;
	/** whether a browser session the host checked signed the caller in; false for a token the client sends itself */
	session?: boolean | null;
	/** the host's opaque token for the browser session, to tell one session from another */
	who?: string | null;
	/** true where the host routes a path without case */
	caseless?: boolean;
	/** false where every pair of the query was read; else the parameters past the ones read, or true */
	queryCut?: boolean | object;
	/** a reader, as `form`'s, of a body the app parses as a form on PUT, PATCH and DELETE alone */
	fields?: ((limit: number) => [object, boolean | object]) | null;
	/** the roles that carry an administrator's rights on this host, 16 at most */
	roles?: readonly string[] | null;
	/** whether the signed-in caller is one of the people who run the site; null where the host does not say */
	staff?: boolean | null;
}

/** One refusal a site keeps for its browser session to confirm, as offers() and offersFor() list it. */
export interface Offer {
	/** the rule's id */
	rule: number;
	/** the decision the rule blocks under */
	at: number;
	/** the browser session, as the record keeps it: a sha256 in hex, never the token */
	key: string;
	method: string;
	path: string;
	/** whether the request carried a query */
	query: boolean;
	/** whether it carried a body */
	body: boolean;
	/** the names of the fields the rule read */
	matched: string[];
	/** the page it was sent from */
	from: string | null;
	/** when it was refused, unix seconds */
	ts: number;
	/** the capability the rule's trial asks for */
	can: string;
	/** as codesafe served them: text to escape */
	cve: string;
	finding: string;
}

/** What the app knows of the caller at a second look. Left out, the first look's answer stands. */
export interface CallerTold {
	authed?: boolean;
	user?: string | number | false | null;
	/** whether a browser session the host checked signed the caller in */
	session?: boolean;
	/** whether the signed-in user is one of the people who run the app */
	staff?: boolean;
	can?: (capability: string) => boolean | null | undefined;
	nonce?: (action: string, value: string) => boolean | null | undefined;
}

/**
 * What a middleware asks the app of one request, each a function of Koa's ctx or of Express's
 * req. The host is typed `any`: a host annotates its own functions, `(ctx: Context) => …`.
 */
export interface CallerOptions {
	/** whether a user is signed in. Only `true` says so. */
	authed?: ((host: any) => boolean) | null;
	/** whether a browser session the host checked signed the caller in */
	session?: ((host: any) => boolean | null | undefined) | null;
	/** the signed-in user's id */
	user?: ((host: any) => string | number | false | null | undefined) | null;
	/** whether the signed-in user has a capability; null where the host cannot say */
	can?: ((host: any, capability: string) => boolean | null | undefined) | null;
	/** whether a nonce holds for an action; null where the host cannot say */
	nonce?: ((host: any, action: string, value: string) => boolean | null | undefined) | null;
	/**
	 * Whether the signed-in user is one of the people who run the app. A signed-in user it answers
	 * `false` for is judged as a caller who is not signed in. Only a boolean counts.
	 */
	staff?: ((host: any) => boolean | null | undefined) | null;
}

/** koaShield()'s and expressShield()'s options. */
export interface ShieldOptions extends CallerOptions {
	/** read on every request: the Consent, or a function of the host that gives it */
	consent: Consent | ((host: any) => Consent);
	/** the visitor's address. Default: the socket's. Behind a proxy: the client's clientAddress(). */
	ip?: ((host: any) => string | null | undefined) | null;
	/** what a platform module reads of the host, by the module's own key */
	options?: object;
	/** whether the app routes a path without case. Default true. */
	caseless?: boolean;
	/** the folder the app is served under. Default '': its host's root. */
	folder?: string;
	/**
	 * Judge the request twice: here as it came, and again where the app calls shieldAgain() or
	 * mounts koaShieldLater() or expressShieldLater(). Default false.
	 */
	later?: boolean;
	/** the roles that carry an administrator's rights in the app, 16 at most */
	roles?: readonly string[] | null;
	/**
	 * Whether the request carries anything the app could sign its caller in by: its session cookie, an
	 * Authorization header, a token in the query. A request it answers `false` for is judged at the first
	 * look as a visitor's. Only `false` says so, and it is read only with `later: true` and without `authed`.
	 */
	credential?: ((host: any) => boolean | null | undefined) | null;
}

/** socketShield()'s options: expressShield()'s, each a function of the upgrade's request. */
export interface SocketOptions extends Omit<ShieldOptions, 'later' | 'folder'> {
	/** where the operations sent over the connection have an address over HTTP, as `/graphql`. Default: the upgrade's own. */
	path?: string;
	/** closes the connection of this upgrade's request. Without it the socket is destroyed. */
	close?: ((req: any) => void) | null;
}

/** socketShield()'s three calls: each says whether the Shield refuses, and none throws. */
export interface SocketShield {
	/** the connection as the GET it is, before a library takes it. With `socket` the refusal is written and the socket closed. */
	upgrade: (req: any, socket?: any) => boolean;
	/** the connection again, once the app knows who is calling. A later call replaces the caller. */
	caller: (req: any, told?: CallerTold | null) => boolean;
	/** one operation, before it runs, as the POST with this JSON body, parsed or as text */
	message: (req: any, body: unknown) => boolean;
}

/** What Kernel's standing() answers of the rules a process holds. */
export interface RulesHeld {
	/** `blocking-only` past the ceiling; under `none` and `unreadable` every request passes */
	state: 'held' | 'blocking-only' | 'none' | 'unreadable';
	/** the match rules, rate rules and virtual patches judged now, and how many of them block */
	rules: number;
	blocking: number;
	/** the listed addresses */
	addresses: number;
	/** when codesafe last confirmed the rules, unix seconds; 0 where none are held */
	pulled_at: number;
}

/** A Koa middleware. The context is typed `any`, so any version of Koa mounts it. */
export type KoaMiddleware = (ctx: any, next: () => Promise<any>) => Promise<any>;

/** An Express or connect middleware. */
export type ExpressMiddleware = (req: any, res: any, next: (error?: any) => void) => void;

export const CONTRACT: number;
export const DIALECT: string;

/** A match rule's words. */
export const FIELDS: string[];
export const OPS: string[];
export const MODE_OBSERVE: string;
export const MODE_BLOCK: string;
export const MODE_PROVEN: string;
export const KIND_MODE_BLOCK: string;
export const KIND_OBSERVE_ALL: string;
export const VALUE_MAX: number;
export const KINDS: string[];

/** A rate rule's. */
export const RATE_KEYS: string[];
export const RATE_LIMIT_MAX: number;
export const RATE_WINDOW_MAX: number;

/** A virtual patch's: its targets, decode steps, tests and callers. */
export const KIND_VPATCH: string;
export const TARGETS: string[];
export const TARGET_PREFIXES: string[];
export const TARGET_JSON_VALUES: string;
export const JSON_VALUES_READ: number;
export const DECODES: string[];
export const DECODED_MAX: number;
export const DECODED_BUDGET: number;
export const JOINED_BYTES: number;
export const HOST_TEST_WEIGHT: number;
export const WORK_BUDGET: number;
export const WORK_BYTES: number;
export const WORK_SUB: number;
export const WORK_KEPT_MIN: number;
export const SPARED_DECODE_BUDGET: number;
export const SPARED_STEP_COST: number;
export const JSON_CAP: number;
export const JSON_UNCOUNTED_MAX: number;
export const JSON_VALUES_MAX: number;
export const JSON_DEPTH: number;
export const TESTS: string[];
export const LIST_TESTS: string[];
export const BARE_TESTS: string[];
export const HOST_TESTS: string[];
export const ENTRY_TESTS: string[];
export const NUMBER_MAX: number;
export const SPECIAL_SCHEMES: string[];
export const CONDITIONS_MAX: number;
export const LIST_MAX: number;
export const DECODE_STEPS_MAX: number;
export const GROUP_ANY: string;
export const GROUP_MIN: number;
export const GROUP_MAX: number;
export const WHO_ANYONE: string;
export const WHO_ANONYMOUS: string;
export const WHO_LACKS: string;

/** What the kernel reads of a request at most, and what a read may cost. */
export const BODY_CAP: number;
export const FILE_BUDGET: number;
export const FILE_READS_BUDGET: number;
export const FILE_TEST_MIN: number;
export const FILE_WEIGHTS: Record<string, number>;
export const REGEX_SUBJECT_CAP: number;
export const HASHED_MAX: number;
export const REGEX_WHOLE_MAX: number;
export const REGEX_WHOLE_BYTES: number;
export const REGEX_WHOLE_BUDGET: number;
export const REGEX_LINEAR_BUDGET: number;
export const REGEX_WORK_MAX: number;
export const WHOLE_WORK: number;
export const LINEAR_WORK_BASE: number;
export const LINEAR_WORK_ONCE: number;
export const LEAN_BASE: number;
export const REGEX_LEAN_BUDGET: number;
export const WORDS_BUDGET: number;
export const HEAVY_READ_SHARE: number;
export const GAP_BUDGET: number;
export const UPLOAD_READ_BUDGET: number;
export const WIDTH_ATOMS: number;
export const NEEDS_SCAN_BYTES: number;
export const WORD_START: number;
export const GAP_PLACE: number;
export const LEAN_SCAN_BYTES: number;
export const LEAN_COUNT: number;
/** whether V8's linear regex engine runs in this process */
export const LINEAR_ENGINE: boolean;
export const RAW_CAP: number;

/** The functions a platform module has. */
export const PLATFORM_MEMBERS: string[];

/** How long a request's reports wait for its response, in ms. */
export const REPORT_WAIT_MS: number;
/** How long a request judged twice waits for its second look after its caller left, in ms. */
export const LOOK_WAIT_MS: number;
/** How many requests of a kernel wait so at a time. */
export const LOOKS_WAITING_MAX: number;
/** How often the open WebSocket connections are held against the kernel's rules, in ms. */
export const SOCKET_CHECK_MS: number;
/** The browser's Fetch Metadata headers a report carries. */
export const FETCH_HEADERS: string[];
export const FETCH_VALUE_MAX: number;

/** A text with PHP's trim() set off its ends. */
export function phpTrim(value: string): string;

/** A text with its ASCII capitals folded, and no other letter. */
export function asciiLower(value: string): string;

/** Whether a value is a platform module. */
export function isPlatform(value: unknown): value is Platform;

/** A Content-Type's media type as PHP reads it: cut at the first `;`, `,` or space, lower case. */
export function mediaType(contentType: unknown): string;

/** Whether a body of this content type is a form. */
export function formType(contentType: unknown): boolean;

/** Whether a body of this content type is JSON to a rule, or to one of the platform modules given. */
export function jsonType(contentType: unknown, platforms?: Platform[]): boolean;

/** What a virtual patch reads off a framework's request: the form, the JSON document, the cookies, the uploads' names. */
export function requestBags(
	contentType: unknown,
	parsed: unknown,
	cookies: object | null | undefined,
	cookieHeader: unknown,
	files: unknown,
	platforms?: Platform[],
): {form: object; json: unknown; cookies: object; files: object};

/** A Cookie header as name => value, the first of a repeated name. */
export function parseCookies(header: unknown): Record<string, string>;

/** A framework's uploads as Facts take them: the keys, and a reader of one upload's bytes. */
export function uploadReading(files: unknown): {
	uploads: object;
	fileReader: (key: string, max: number, head?: boolean) => string | Uint8Array | number | null;
};

/** The trace id of a W3C traceparent header; null where it is absent or malformed. */
export function traceOf(header: unknown): string | null;

/** The browser's Fetch Metadata out of a request's headers (lowercase names). */
export function fetchOf(headers: object | null | undefined): Record<string, string>;

/**
 * The query and the form as a platform module's app reads them; null where no module given says
 * how it parses them, and the framework's own reading stands.
 */
export function requestInput(
	platforms: Platform[],
	uri: unknown,
	contentType: unknown,
	parsed: unknown,
	raw: (() => unknown) | null | undefined,
	method?: string,
): {
	query: object;
	queryCut: boolean | object;
	form?: (limit?: number) => [object, boolean | object];
	fields?: (limit?: number) => [object, boolean | object];
} | null;

/**
 * The armed request the calling code serves, for the witnesses only the app has
 * (`armedNow()?.statement(sql)`); null while none is armed.
 */
export function armedNow(): Armed | null;

/**
 * A request's second look, for a host whose Shield judges twice (`later`): called where the app
 * knows the caller and has parsed the body. `host` is Koa's ctx or Express's req. The look judges
 * whatever became of the answer: a request whose caller left is judged as any other.
 *
 * Without `run`: true where the request was refused (the answer is written, and the app ends the
 * request), else false; a promise of either where codesafe is asked first. Never throws.
 */
export function shieldAgain(host: any, told?: CallerTold | null): boolean | Promise<boolean>;
/**
 * With `run`, the rest of the chain: what it returns, undefined after a refusal; a promise of
 * either where codesafe is asked first.
 */
export function shieldAgain<Result>(
	host: any,
	told: CallerTold | null | undefined,
	run: () => Result,
): Result | undefined | Promise<Awaited<Result> | undefined>;

/** shieldAgain() as a Koa middleware, mounted where the app knows the caller and has parsed the body. */
export function koaShieldLater(options?: CallerOptions): KoaMiddleware;

/** The same for Express and connect. */
export function expressShieldLater(options?: CallerOptions): ExpressMiddleware;

/**
 * The Shield as a Koa middleware: judges each request, refuses with 403 or 429 where a rule
 * blocks and the Consent enforces, and fails open on everything else.
 */
export function koaShield(kernel: Kernel, options: ShieldOptions): KoaMiddleware;

/** The same for Express, connect and node:http. */
export function expressShield(kernel: Kernel, options: ShieldOptions): ExpressMiddleware;

/**
 * WebSocket connections, which pass no middleware: beside koaShield() or expressShield() on the same
 * kernel. An open connection is judged again once the kernel holds other rules.
 */
export function socketShield(kernel: Kernel, options: SocketOptions): SocketShield;

/**
 * What an adapter tells the kernel of one request. The kernel never reads a request object: an
 * adapter for another framework builds Facts as the middlewares here do.
 */
export class Facts {
	#private;
	
	/** the bytes of the uri a report names at most */
	static readonly RAW_URI_MAX: number;
	/** the bytes of the host's token for a browser session at most */
	static readonly WHO_MAX: number;
	/** the capability a rule's `lacks:staff` asks of the host's `staff` alone */
	static readonly STAFF: 'staff';
	/** the role names a host tells at most */
	static readonly ROLES_MAX: number;
	static readonly ROLE: RegExp;
	static readonly BODY_BYTES_MAX: number;
	/** a host's name as a report may carry it, and its bytes at most */
	static readonly HOST_NAME: RegExp;
	static readonly HOST_NAME_MAX: number;
	
	/** the roles a host names, as the kernel reads a request by them; null for none */
	static rolesOf(given: unknown): object | null;
	/** a value as an address a rule reads: a bare v4 or v6 address, else '' */
	static address(value: unknown): string;
	/** a value as the byte string a rule reads */
	static bytes(value: unknown): string;
	/** a request uri's raw query, '' for none */
	static rawQuery(raw: string): string;
	/**
	 * The `body` of Facts for a framework's request: `parsed` what the framework parsed, `raw` a
	 * function answering the body as sent where the framework kept it. Null where there is none.
	 */
	static bodyReader(
		contentType: unknown,
		parsed: unknown,
		raw: (() => string | Uint8Array | null | undefined) | null,
		most?: number,
	): ((limit?: number) => [string, boolean]) | null;
	
	constructor(facts?: FactsOptions);
	
	method: string;
	/** the uri as received, before the decoding: what a report names */
	rawUri: string;
	/** the uri decoded once, as bytes */
	uri: string;
	ua: string;
	/** an address, or '' */
	ip: string;
	authed: boolean;
	user: string;
	query: Record<string, any>;
	queryCut: boolean | object;
	cookies: Record<string, any>;
	headers: Record<string, any>;
	files: Record<string, any>;
	callerKnown: boolean;
	uploads: Record<string, any>;
	platforms: Platform[];
	options: Record<string, any>;
	request: Record<string, any> | null;
	session: boolean | null;
	who: string | null;
	caseless: boolean;
	roles: object | null;
	staff: boolean | null;
	
	/** this request as the caller known for it */
	known(): Facts;
	/** the request as the client sent it */
	sent(): Facts;
	/** whether the signed-in user has a capability; null where the host cannot say */
	can(capability: string): boolean | null;
	/** the request's path, decoded, as bytes */
	path(): string;
	/** the body as a rule reads it, as bytes */
	body(): string;
	/** whether the body was longer than the kernel reads */
	bodyWasCapped(): boolean;
	/**
	 * The host a report names its request by: the Host header without its port, or an HTTP/2 request's
	 * `:authority`; '' unless it reads as a host's name or as an IPv6 address in its brackets.
	 */
	reportedHost(): string;
}

/** The three switches, read from the host's config on every request. */
export class Consent {
	constructor(switches?: Switches);
	
	detect: boolean;
	enforce: boolean;
	kill: boolean;
	
	/** whether the Shield judges at all */
	active(): boolean;
	/** whether it refuses where a rule is set to block */
	blocks(): boolean;
}

/** pass, observe or block, and why. status() says what an adapter answers. */
export class Verdict {
	static readonly PASS: 'pass';
	static readonly OBSERVE: 'observe';
	static readonly BLOCK: 'block';
	static readonly KIND_OBSERVE: 'shield_observe';
	static readonly KIND_BLOCK: 'shield_block';
	static readonly KIND_RATE: 'shield_rate';
	/** a blocking rule held as an observe: the host could not answer its who or its nonce */
	static readonly REASON_UNANSWERED: 'unanswered';
	/** decided on what the kernel did not read whole */
	static readonly REASON_UNREAD: 'unread';
	/** a block a signed-in user stepped back on this site */
	static readonly REASON_STEPPED: 'stepped';
	/** a block that held only on the sign-in form's own fields: observed */
	static readonly REASON_SIGN_IN: 'sign_in';
	/** a refusal codesafe answered a held request with */
	static readonly REASON_HOLD: 'hold';
	static readonly TAG_STALE: 'stale';
	static readonly TAG_WORK: 'work';
	static readonly TAG_STEPPED: 'stepped';
	
	static pass(reason?: string): Verdict;
	
	constructor(
		outcome: Outcome,
		rule?: Rule | null,
		matched?: string,
		reason?: string,
		count?: number,
		retryAfter?: number,
		also?: Verdict[],
		rated?: boolean,
	);
	
	outcome: Outcome;
	/** the rule that decided it; null for a pass and for a held request's refusal */
	rule: Rule | null;
	/** the piece of the request the rule matched, as bytes */
	matched: string;
	reason: string;
	/** a rate rule's count */
	count: number;
	/** seconds until a rate rule's window ends */
	retryAfter: number;
	/** the other rules the request matched in observe */
	also: Verdict[];
	/** whether the rate rules were judged for this request, and so counted it */
	rated: boolean;
	
	/** this verdict with the other observations of its request beside it */
	with(also: Verdict[], rated: boolean): Verdict;
	isPass(): boolean;
	isBlock(): boolean;
	isRate(): boolean;
	kind(): 'shield_observe' | 'shield_block' | 'shield_rate';
	/** 403 for a match block, 429 for a rate block, 200 to carry on */
	status(): 200 | 403 | 429;
}

/** The regex gate the kernel holds a rule's pattern to. The kernel's own: nothing a host calls. */
export class RegexGate {
}

/** A ruleset as the kernel keeps it: what Kernel's ruleset() answers. */
export class Ruleset {
	#private;
	
	/** the rule id a listed address and the heartbeat are counted under */
	static readonly THREAT_RULE: number;
	static readonly KIND_THREAT: 'threat';
	
	static isRate(rule: Rule): boolean;
	static isVpatch(rule: Rule): boolean;
	/** whether a mode refuses */
	static blocks(mode: unknown): boolean;
	/** whether a text is a ruleset version */
	static isVersion(version: unknown): boolean;
	
	/** the rules this kernel judges, in the door's order */
	rules: Rule[];
	/** when it was last pulled, unix seconds */
	fetchedAt: number;
	/** false for a contract this kernel does not know and for a refused key: every request passes */
	usable: boolean;
	project: string;
	version: string;
	/** the ids of the rules the door served that this kernel left out */
	dropped: number[];
	
	isRefused(): boolean;
	/** whether the last good pull lies longer back than `ceiling` seconds */
	isStale(now: number, ceiling: number): boolean;
	/** the rule of an id; null for none */
	ruleOf(id: number): Rule | null;
}

/**
 * The ruleset in memory and in a JSON file, and the counters, which are this process's alone.
 * Without a file the ruleset is kept in memory only.
 */
export class Store {
	#private;
	
	constructor(file?: string);
	
	file: string;
	
	/** the record as stored; null for none */
	read(): unknown;
	/** how many entries the counter maps hold */
	sizes(): {counters: number; networks: number; had: number; once: number; within: number; vouchFailed: number};
	/** have the next pull run whatever its interval says */
	forcePull(on?: boolean): void;
}

/** Pulls a project's rules from codesafe, judges requests by them and reports what matched. */
export class Kernel {
	#private;
	
	/** seconds between two pulls */
	static readonly INTERVAL: number;
	/** the age of the last good pull, in seconds, past which only the blocking rules are kept */
	static readonly CEILING: number;
	/** seconds a failed pull holds the next off */
	static readonly RETRY: number;
	static readonly TIMEOUT_MS: number;
	/** the bytes of `matched` a report carries at most */
	static readonly MATCHED_MAX: number;
	/** the reports of match rules and virtual patches one request sends at most */
	static readonly REPORTS_MAX: number;
	static readonly USER_AGENT: string;
	/** what this kernel can judge, as the pull names it before the caller's words */
	static readonly KINDS: string;
	static readonly KIND_CALLER: 'caller';
	static readonly KIND_CALLER_UNKNOWN: 'caller-unknown';
	static readonly KIND_CALLER_LATER: 'caller-later';
	static readonly KIND_STAFF: 'staff';
	static readonly HEADER_KINDS: string;
	static readonly HEADER_PLATFORMS: string;
	static readonly HEADER_VERSION: string;
	/** the machine's name a pull carries */
	static readonly HEADER_SERVER: string;
	/** standing()'s states */
	static readonly HOLDS: 'held';
	static readonly HOLDS_BLOCKING: 'blocking-only';
	static readonly HOLDS_NONE: 'none';
	static readonly HOLDS_UNREADABLE: 'unreadable';
	/** the response header the decoy's path is handed in */
	static readonly HEADER_BAIT: string;
	static readonly PLATFORM_CORE: 'core';
	/** hostSaid()'s word for a body sent and none handed to the Shield */
	static readonly HOST_BODY_NOT_HANDED: 'body-not-handed';
	static readonly PULL_OFF: 'off';
	static readonly PULL_SKIPPED: 'skipped';
	static readonly PULL_LOCKED: 'locked';
	static readonly PULL_FRESH: 'fresh';
	static readonly PULL_UNCHANGED: 'unchanged';
	static readonly PULL_REFUSED: 'refused';
	static readonly PULL_FAILED: 'failed';
	/** the rule id every counted request is an entry of */
	static readonly HEARTBEAT: number;
	/** hits()' field prefixes and what each counts */
	static readonly HIT_FIELDS: Record<string, string>;
	
	/** the key a stored ruleset is sealed under, derived from an API key; '' for none */
	static sealKey(apiKey: string): string;
	/** the machine's name as its reports and pulls spell it; '' for none */
	static serverName(name?: string | null): string;
	
	constructor(options: KernelOptions);
	
	url: string;
	key: string;
	interval: number;
	ceiling: number;
	timeoutMs: number;
	/** the platform modules this kernel reads: what an adapter hands Facts */
	platforms: Platform[];
	
	store(): Store;
	/**
	 * Whether the host tells who is signed in; null says nothing. `later` says that a host that tells does so at
	 * a request's second look alone. A middleware sets it when it is built.
	 */
	callerTold(told: boolean | null, later?: boolean): this;
	/** Whether the host tells which signed-in callers run the site. */
	staffTold(told: boolean): this;
	/** Something the host's own setup keeps from the kernel: logged once, and named at every pull. */
	hostSaid(word: string): void;
	/** what the pull names in X-Shield-Kinds */
	kinds(): string;
	/** the cached ruleset; null without a store */
	ruleset(): Ruleset | null;
	/** Whether this process holds rules, and since when: for the app's own health check. No pull, no network, never throws. */
	standing(now?: number): RulesHeld;
	
	/** The conditional GET of the project's rules. Never rejects. */
	pull(consent: Consent, now?: number, force?: boolean): Promise<PullResult>;
	/** The pull on a timer, every `everyMs` (default 60000); it never holds the process open. */
	schedule(consent: Consent | (() => Consent), everyMs?: number): this;
	/** Stops schedule()'s timer. */
	stop(): void;
	/** A codesafe answer named the ruleset's version: the next pull is forced where it differs. Whether it was. */
	nudge(version: string): boolean;
	/** A minute's hits as rollup fields, for the client's `rollupExtra`. */
	hits(minute: number): Record<string, number>;
	
	/** The request judged: no count, no report. Fails open. */
	judge(facts: Facts, consent: Consent, now?: number): Verdict;
	/** The request judged again for a caller told only after `first`; a rate rule counts it once. */
	rejudge(first: Verdict, facts: Facts, consent: Consent, now?: number): Verdict;
	/** Judge, count, report. An adapter turns a block into its own 403 or 429. */
	handle(facts: Facts, consent: Consent, now?: number): Verdict;
	/** A verdict counted and reported: what handle() does once judge() has spoken. */
	settle(verdict: Verdict, facts: Facts, consent: Consent, now?: number): Verdict;
	/** A handler the host's app matched, judged by the virtual patches that name a module's handler alone. */
	routed(facts: Facts, consent: Consent, now?: number): Verdict;
	/** The verdict on a request an adapter could not read: a refusal where a rule would block it, else null. */
	unreadable(consent: Consent): Verdict | null;
	report(verdict: Verdict, facts: Facts, now?: number): void;
	count(verdict: Verdict, now?: number): void;
	
	/** The decoy's path for the app's robots answer, as `Disallow: <path>`; '' while the consent is not active. */
	decoy(consent: Consent): string;
	/** The decoy's path to hand a caller in a response header; null where none is handed. */
	bait(facts: Facts, consent: Consent, status?: number | null, now?: number | null): string | null;
	
	/** The request armed after it was judged, for the host's witnesses to speak to; null where it is not. */
	arm(facts: Facts, consent: Consent, verdict: Verdict, started?: number | null): Armed | null;
	/** What the witnesses of an armed request saw, reported once. Whether a report went out. */
	landed(armed: Armed, facts: Facts, now?: number): boolean;
	/**
	 * An armed request held before the app runs it. Null where nothing is asked; else a promise of
	 * a refusal, or of null where the request runs. Never rejects.
	 */
	hold(armed: Armed, facts: Facts, consent: Consent, now?: number, refuses?: boolean): Promise<Verdict | null> | null;
	
	/** A browser session the host proved, by its token as Facts' `who` takes it: only its refusals keep an offer. */
	vouch(who: string, now?: number): boolean;
	/** Ends a session's vouch, by its key as offers() lists it. */
	unvouch(key: string): boolean;
	/** The queued vouches written now, for a host whose process ends with its request. */
	flush(): boolean;
	/** Every refusal still open for a person to confirm, oldest first. */
	offers(now?: number): Offer[];
	/** The open refusals of one browser session, by its token. */
	offersFor(who: string, now?: number): Offer[];
	/**
	 * A block stepped back on this site because a person the host allows confirmed an offer of it.
	 * `caller` is the confirming request. Whether it was stepped back.
	 */
	stepBack(rule: number, at: number, caller: Facts, now?: number, key?: string | null): boolean;
	/** An offer dropped: a person dismissed it. */
	dismiss(rule: number, who?: string | null, key?: string | null): boolean;
}

/**
 * A request the kernel let pass and armed: what its values carried, and what the host then saw
 * the app do with it. A witness only watches.
 */
export class Armed {
	#private;
	
	/** the kind a landed request is reported under */
	static readonly KIND: 'shield_landed';
	static readonly DATABASE: 'database';
	static readonly FETCH: 'fetch';
	static readonly USERS: 'users';
	static readonly CONTENT: 'content';
	static readonly TIME: 'time';
	static readonly INSIDE: 'inside';
	static readonly WITNESSES: Witness[];
	static readonly ADMIN_CREATED: 'admin_created';
	static readonly ROLE_RAISED: 'role_raised';
	static readonly REGISTRATION_OPENED: 'registration_opened';
	static readonly DEFAULT_ROLE_RAISED: 'default_role_raised';
	static readonly USER_WORDS: UserWord[];
	
	/** whether a signed-in member sent the request */
	member(): boolean;
	/** whether a witness can speak for this request at all */
	wants(witness: Witness): boolean;
	/** The database witness: a statement the app runs. */
	statement(sql: string | Uint8Array): void;
	/** The fetch witness: a url the app asks for. Whether it spoke. */
	fetched(url: string): boolean;
	/** The inside witness: a url the app asked for whose call went out. Whether it spoke. */
	reached(url: string): boolean;
	/** The users witness: what the app changed of its users or its sign-up. */
	user(word: UserWord): void;
	/**
	 * Whether what armed the request is a reason to hold it before the app runs it: a watching rule it matched, a
	 * mark of any kind but a host's, or a host it named that is inside the site's own network.
	 */
	holdable(): boolean;
	/** whether a witness spoke */
	spoke(): boolean;
	/** the witnesses that spoke */
	witnesses(): Witness[];
}

/**
 * A GraphQL document, read as far as a mark needs one: whether a value is a document whose strings are plain,
 * where its arguments open, and the strings it holds.
 */
export class Graphql {
	#private;
	
	/** the words an operation begins with where it does not begin with `{` */
	static readonly OPERATIONS: string[];
	/** the word a fragment begins with */
	static readonly FRAGMENT: 'fragment';
	/** the word before the type a fragment is of */
	static readonly ON: 'on';
	/** how deep selections, lists and objects may nest */
	static readonly DEPTH: number;
	/** the bytes of one request's documents that are read for their strings, over all of them */
	static readonly STRINGS_BYTES: number;
	
	/**
	 * Where the arguments of a GraphQL document open, the place of each `(`, when the value is a document whose
	 * strings are plain; null for any other value. `seen.documents` is how many bytes a request's pass may still
	 * read as GraphQL.
	 */
	static opens(value: unknown, seen?: {documents: number} | null): number[] | null;
	/** whether a value is a GraphQL document whose strings are plain */
	static plain(value: unknown): boolean;
	/** a text with a blank where each of a document's arguments opens */
	static closed(text: string, opens: number[]): string;
	/** the strings a GraphQL document holds, each as its server hands it to the app; `limit` at most */
	static strings(text: string, limit?: number): string[];
	
	constructor(text: string, cut: boolean);
}

/** Hold and ask: the question a kernel puts to codesafe about an armed request. The kernel's own: nothing a host calls. */
export class Hold {
	/** the kind a held request is reported under */
	static readonly KIND: 'shield_hold';
}
