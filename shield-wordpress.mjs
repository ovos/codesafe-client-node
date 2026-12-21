/**
 * ovos/codesafe Shield — WordPress's kernel module for Node, vendored beside
 * the kernel (shield.mjs), the twin of client-php/Shield/Wordpress.php: what
 * WordPress makes of a request that the core does not read alike for every
 * platform. Its REST route (target `rest`, in either spelling, under the
 * site's REST prefix), its batch route (each request a batch lists reaches
 * its own route's handler), its XML-RPC call (target `xmlrpc`, the method;
 * `xmlrpc:<dot.path>`, a parameter, base64 decoded as the server decodes it;
 * the host hands the body as sent as Facts' `raw`), the shortcode and block
 * attributes a decode step reads (`shortcode:<tag>.<attribute>`,
 * `block:<namespace/name>.<dot.path>`) and the JSON types WordPress reads as
 * JSON. A kernel not given this module
 * drops a rule that names these words at the pull and reads none of them:
 * nothing is guessed. Facts derived at a REST dispatch with the route
 * WordPress matched (OPTION_ROUTE, the PHP twin's) read that route alone for
 * `rest`; only the WordPress plugin hands one. Only a Node host in front of
 * WordPress loads it:
 *
 *   import {Kernel, Facts} from './shield.mjs';
 *   import {Wordpress, wordpress} from './shield-wordpress.mjs';
 *
 *   const kernel = new Kernel({url, key, store, platforms: [wordpress]});
 *   const facts = new Facts({..., platforms: kernel.platforms,
 *       options: {[Wordpress.OPTION_REST_PREFIX]: 'wp-json'}});    // the site's REST prefix, when it is not wp-json
 *
 * koaShield and expressShield hand Facts the kernel's platforms by themselves,
 * and the REST prefix given as their `options`.
 * Zero dependencies but the kernel; byte-identical in every consumer, like the kernel.
 */

import {Facts, GROUP_ANY, Kernel, asciiLower, phpTrim} from './shield.mjs';

/** the bytes PCRE's `\s` is, and its `\S` */
const SPACE = '[\\t\\n\\v\\f\\r ]';
const NOT_SPACE = '[^\\t\\n\\v\\f\\r ]';

/** text as the bytes PHP holds it: its UTF-8 encoding, one character a byte */
const utf8Bytes = (text) => Buffer.from(String(text), 'utf8').toString('latin1');

/** a key set as PHP sets one on an array: `__proto__` is a key like any other, never the object's prototype */
const own = (object, key, value) => {
	// any other key an assignment sets the same way, at a fraction of the cost
	if (key === '__proto__') {
		Object.defineProperty(object, key, {value, writable: true, enumerable: true, configurable: true});
	} else {
		object[key] = value;
	}
};

export class Wordpress {
	/** the word X-Shield-Platforms names this module by */
	static NAME = 'wordpress';
	
	/** the REST route in either spelling, and the XML-RPC method a call names: frame targets with no name, which select the handler a request reaches */
	static TARGETS = ['rest', 'xmlrpc'];
	
	/** the targets that take a name: `xmlrpc:<dot.path>`, a parameter of the XML-RPC call — positional from 0, a struct member by its name, `*` any */
	static PREFIXES = ['xmlrpc'];
	
	/** what X-Shield-Platforms names beside `wordpress` for this module: it reads the XML-RPC targets, which a module before them drops at the pull */
	static WORD_XMLRPC = 'wordpress-xmlrpc';
	
	/** the script WordPress's XML-RPC server runs as */
	static XMLRPC_SCRIPT = '/xmlrpc.php';
	
	/**
	 * the elements a call holds at most, IXR_Message's own limit (the xmlrpc_element_limit filter's default): WordPress
	 * refuses a message with more than twice as many `<`, unless a site raised it, so past it a call is unread rather
	 * than refused
	 */
	static XMLRPC_ELEMENTS_MAX = 30000;
	
	/** Facts' options key for the REST API's path prefix — rest_get_url_prefix(); none is WordPress's default, wp-json */
	static OPTION_REST_PREFIX = 'rest_prefix';
	
	/**
	 * Facts' options key for the route WordPress's REST server matched, where a host hands the kernel a dispatch (Facts'
	 * derived()): WP_REST_Request::get_route(), which the `rest` target then reads alone — the PHP twin's
	 */
	static OPTION_ROUTE = 'route';
	
	/**
	 * Facts' options key, beside OPTION_ROUTE, for the methods the matched handler runs as beside the method dispatched:
	 * GET for a HEAD request on a handler without a HEAD method, which WordPress serves with its GET one
	 */
	static OPTION_METHODS = 'methods';
	
	/** the parameters a REST route is named by in a request: WP::parse_request() reads rest_route from the query and the form */
	static ROUTE_TARGETS = ['query:rest_route', 'body:rest_route', 'request:rest_route'];
	
	/** the tests by which a `path` condition names the URL it holds on (namesHandler()) */
	static NAMING_TESTS = ['equals', 'in', 'prefix', 'suffix', 'contains', 'regex'];
	
	/** the targets a batch's sub-request never carries itself: its handler reads the batch request's (batchReaches()) */
	static BATCH_OWN_TARGETS = ['cookie', 'file', 'file-content', 'xmlrpc'];
	
	/** the tests by which a `path` condition holds on listed paths alone, or on what starts with one (#pathMeets()) */
	static BATCH_PATH_TESTS = ['equals', 'in', 'prefix'];
	
	/** what a path naming a script file ends in (#pathMeets()) */
	static SCRIPT_SUFFIX = '.php';
	
	/** WordPress's batch route: each request it lists reaches its own route's handler */
	static BATCH_ROUTE = '/batch/v1';
	
	/**
	 * the scripts every WordPress has at the site's root that never run WP::parse_request(), where rest_route and the
	 * REST method override mean nothing: index.php, wp-activate.php, wp-signup.php, wp-trackback.php and
	 * wp-blog-header.php run it, and so do admin-ajax.php (its fetch-list) and wp-admin's list screens through wp(). A
	 * script a site may lack is none of them — xmlrpc.php, wp-mail.php and wp-links-opml.php, which hardening deletes,
	 * and wp-config.php, which may sit above the root — since Apache runs a missing one as index.php
	 */
	static SCRIPTS_NO_ROUTER = ['/wp-login.php', '/wp-cron.php', '/wp-comments-post.php', '/wp-load.php', '/wp-settings.php', '/wp-admin/admin-post.php'];
	
	/**
	 * the batch's sub-requests judged at most — WordPress refuses a batch of more requests than rest_get_max_batch_size,
	 * 25 unless a site raises it, so one past this runs nothing honest, and a vpatch its unread requests may reach fails
	 * closed (overflows()). The count is WordPress's limit, not the bytes: a batch within it whose body the host did not
	 * hand over does not overflow, since an editor saving 25 posts past 160 KiB each sends one; it is refused where
	 * Kernel.REFUSE_UNREAD names UNREAD_UNPINNED
	 */
	static BATCH_MAX = 1000;
	
	/** the pairs PHP's parse_str() reads of a query at most: PHP's max_input_vars as it ships (parseStr()) */
	static MAX_INPUT_VARS = 1000;
	
	/**
	 * The parameters WordPress routes a request by, read off its query and its form: the REST route, the method
	 * override, a batch's list. One named past the pairs read may route the request where the kernel did not see
	 * (inputCut())
	 */
	static ROUTED_BY = ['rest_route', '_method', 'requests'];
	
	/** the levels of brackets PHP's parse_str() reads in a name: max_input_nesting_level as PHP ships it; past them the name is dropped (parseStr()) */
	static MAX_INPUT_NESTING = 64;
	
	/**
	 * the shortcodes or blocks one decode step reads in a value at most: no post carries that many of one tag, and
	 * the read costs under 60 ms there in the PHP twin; past them the value is not read in full and the condition
	 * holds as one past DECODED_MAX does (Kernel.patched())
	 */
	static OCCURRENCES_MAX = 16384;
	
	/** the attribute text of shortcodes or blocks one decode step reads in a value at most — the PHP twin's ATTRIBUTES_MAX */
	static ATTRIBUTES_MAX = 1048576;
	
	/** a shortcode tag as WordPress's add_shortcode() takes one, in printable ASCII: never `<>&/[]=` or a space */
	static SHORTCODE_TAG = /^[^<>&/[\]\x00-\x20=\x7f-￿]{1,100}$/;
	
	/** a block's `namespace/name` as WordPress's block parser reads one */
	static BLOCK_NAME = /^[a-z][a-z0-9_-]*\/[a-z][a-z0-9_-]*$/;
	
	/**
	 * WordPress's shortcode_parse_atts() pattern (get_shortcode_atts_regex()) over byte strings: `\w` and `\s`
	 * spelled as the bytes PCRE reads them, JavaScript's `\s` taking more
	 */
	static SHORTCODE_ATTRIBUTES = new RegExp(`([A-Za-z0-9_-]+)${SPACE}*=${SPACE}*"([^"]*)"(?:${SPACE}|$)|([A-Za-z0-9_-]+)${SPACE}*=${SPACE}*'([^']*)'(?:${SPACE}|$)`
		+ `|([A-Za-z0-9_-]+)${SPACE}*=${SPACE}*([^\\t\\n\\v\\f\\r '"]+)(?:${SPACE}|$)|"([^"]*)"(?:${SPACE}|$)|'([^']*)'(?:${SPACE}|$)|(${NOT_SPACE}+)(?:${SPACE}|$)`, 'g');
	
	name() {
		return Wordpress.NAME;
	}
	
	targets() {
		return Wordpress.TARGETS;
	}
	
	/** its targets that take a name (a module's optional prefixes()) */
	prefixes() {
		return Wordpress.PREFIXES;
	}
	
	/** the words a door serves its XML-RPC targets to a kernel by (a module's optional words()) */
	words() {
		return [Wordpress.WORD_XMLRPC];
	}
	
	values(target, facts) {
		if (target === 'rest') {
			return Wordpress.routes(facts);
		}
		const call = target === 'xmlrpc' || target.startsWith('xmlrpc:') ? Wordpress.xmlrpcCall(facts) : null;
		if (call === null || call === false) {
			return [];
		}
		if (target === 'xmlrpc') {
			return call.methods;
		}
		
		// a parameter of the call, and of each call system.multicall lists: any of them is enough
		return call.params.flatMap((params) => Wordpress.paramsAt(params, target.slice('xmlrpc:'.length)));
	}
	
	/** whether an XML-RPC target was not read whole for this request (a module's optional unread(), xmlrpcCall()) */
	unread(target, facts) {
		return (target === 'xmlrpc' || target.startsWith('xmlrpc:')) && Wordpress.xmlrpcCall(facts) === false;
	}
	
	decodes(step) {
		return Wordpress.shortcodeStep(step) !== null || Wordpress.blockStep(step) !== null;
	}
	
	decode(step, value) {
		const shortcode = Wordpress.shortcodeStep(step);
		if (shortcode !== null) {
			const [found, cut] = Wordpress.shortcodes(value, shortcode[0]);
			const values = [];
			for (const attributes of found) {
				for (const [name, one] of attributes) {
					// a positional attribute's name is its place
					if (shortcode[1] === '*' || name === shortcode[1]) {
						values.push(one);
					}
				}
			}
			
			return [values, cut];
		}
		const block = Wordpress.blockStep(step);
		if (block !== null) {
			const [found, cut] = Wordpress.blocks(value, block[0]);
			
			return [found.flatMap((attributes) => Kernel.pickJson(attributes, block[1])), cut];
		}
		
		return [[], false];
	}
	
	/** a batch's sub-requests (batched()), and whether the kernel did not read them all (batchUnread()) */
	subRequests(facts) {
		return [Wordpress.batched(facts), Wordpress.batchUnread(facts)];
	}
	
	reaches(rule, facts) {
		return Wordpress.batchReaches(rule, facts);
	}
	
	/** whether the batch lists more requests than the kernel reads (batchOverflows()): WordPress refuses one past its own count, so nothing honest fails closed */
	overflows(facts) {
		return Wordpress.batchOverflows(facts);
	}
	
	jsonType(contentType) {
		return Wordpress.jsonMediaType(contentType);
	}
	
	/**
	 * A query's or a urlencoded body's bytes as WordPress reads them: PHP parsed them (parsePairs()), which reads
	 * `rest.route` as rest_route and keeps the last of a repeated name (a module's optional parseInput(): the adapters
	 * read the query and the form through it, never as the framework parsed them)
	 */
	parseInput(raw) {
		return Wordpress.parseStr(String(raw ?? ''));
	}
	
	/**
	 * The same bytes' fields with their cut: the pairs not read, kept to be asked (Tail), false where all were read
	 * and none took another's place (a module's optional parseCut(); Facts' queryCut, formCut). `whole` for the body PHP's own reader fills $_POST
	 * from, which does not end at a NUL and counts its pairs its own way (#readPairs()); `most`, the bytes of it whose
	 * pairs are read. A kernel that asks parseInput() alone reads the fields and no cut
	 */
	parseCut(raw, whole = false, most = Infinity) {
		return Wordpress.parsePairs(String(raw ?? ''), whole === true, typeof most === 'number' ? most : Infinity);
	}
	
	/** a Cookie header's bytes as WordPress reads them: PHP's $_COOKIE (cookies(); a module's optional parseCookies()) */
	parseCookies(header) {
		return Wordpress.cookies(String(header ?? ''));
	}
	
	/**
	 * The method WordPress runs a REST request as (WP_REST_Server::serve_request()): `_method` in the query, else the
	 * X-HTTP-Method-Override header, upper-cased by set_method(). Null off a REST route (routes()), for a batch's
	 * sub-request — serve_batch_request_v1() takes the method the item names — where neither is sent, and at a dispatch,
	 * whose method is the one WordPress dispatched
	 */
	appMethod(facts) {
		if (Wordpress.matched(facts) !== null) {
			return null;
		}
		// beside a kernel older than this module, which never asks appMethods(), the override alone would turn a vpatch on
		// the method of a `.php` that may run itself off: there the method sent stands. Only there: a folder or an index.php
		// under wp-content/ may fall to the front controller, which runs the override, and that kernel reads one method
		const script = facts.scriptPath();
		// PCRE's `$`, as the PHP twin reads it: the end, or before a newline that ends the path
		const named = /\.php\n?$/i.test(script) && /(^|\/)index\.php\n?$/i.test(script) === false;
		if (facts.outer !== null || Wordpress.routes(facts).length === 0 || (typeof facts.appMethods !== 'function' && named)) {
			return null;
		}
		const override = facts.query._method ?? facts.headers['x-http-method-override'] ?? null;
		
		return typeof override === 'string' && override !== '' ? override.toUpperCase() : null;
	}
	
	/**
	 * Whether WordPress names the handler the request reached and every method it runs as (a module's optional
	 * decidesMethods()): at a dispatch (OPTION_ROUTE) the methods the host named (appMethods()) are all, so a HEAD on a
	 * handler with its own HEAD method stays a HEAD
	 */
	decidesMethods(facts) {
		return Wordpress.matched(facts) !== null;
	}
	
	/**
	 * The methods WordPress may run the request as beside appMethod() (a module's optional appMethods()): the method
	 * sent beside the override, where the script the path names may run itself rather than WordPress's front controller
	 * (scriptMayRun()) — the server decides which runs, and the script runs as sent; and GET for a REST request run as
	 * HEAD, whose route WordPress serves with its GET handler where it has no HEAD one. At a dispatch, the methods the
	 * host named for the matched handler (OPTION_METHODS)
	 */
	appMethods(facts) {
		if (Wordpress.matched(facts) !== null) {
			const named = facts.options[Wordpress.OPTION_METHODS];
			
			return (Array.isArray(named) ? named : []).filter((method) => typeof method === 'string');
		}
		const methods = this.appMethod(facts) !== null && Wordpress.scriptMayRun(facts) ? [facts.method.toUpperCase()] : [];
		if ([facts.appMethod(), ...methods].includes('HEAD') && Wordpress.routes(facts).length > 0) {
			methods.push('GET');
		}
		
		return methods;
	}
	
	/**
	 * Whether a rule names a REST handler by the URL that reaches it (a module's optional namesHandler()): a `rest`
	 * condition, a `path` under the site's REST prefix or a rest_route parameter, plain or in a group, by a test that
	 * names a value (no `not_` test). Its `method` then reads the method WordPress runs the handler as; a rule naming none
	 * patches code that runs with the method sent (an init hook), whatever the override says — the PHP twin's
	 */
	namesHandler(rule, facts) {
		const prefix = Wordpress.#foldedPrefix(facts);
		
		return (Array.isArray(rule?.conditions) ? rule.conditions : []).some((entry) =>
			(entry !== null && typeof entry === 'object' && Object.hasOwn(entry, GROUP_ANY) ? (Array.isArray(entry[GROUP_ANY]) ? entry[GROUP_ANY] : []) : [entry])
				.some((member) => {
					const target = String(member?.target ?? '');
					const test = String(member?.test ?? '');
					if (target === 'rest' || (Wordpress.ROUTE_TARGETS.includes(target) && test.startsWith('not_') === false)) {
						return true;
					}
					if (target !== 'path' || Wordpress.NAMING_TESTS.includes(test) === false) {
						return false;
					}
					
					// a path under the prefix, or the prefix itself (the index route)
					return Wordpress.#foldedPaths(member)
						.some((path) => path.includes(`${prefix}/`) || path.endsWith(prefix));
				}));
	}
	
	/**
	 * Whether a rule's code is a handler WordPress runs only once it has signed the caller in (a module's optional
	 * behindSignIn(), Kernel.callerOf()): one of its conditions, which all must hold, names a REST handler or the XML-RPC
	 * call (signsInFirst()). A group counts by its members that hold on this request (Kernel.condition()): one at least,
	 * and every one that holds names one — `any: [rest, body:action]` is the handler's for a save to the route, and code
	 * on init's once `action` is sent, whatever URL comes with it. Anything else runs before WordPress has signed anyone
	 * in — an init hook for an XML-RPC call or an application password — and is judged as the caller the request stands
	 * as: a REST rule spelled so this does not see the prefix (`path contains /fx/v1/`) too, and a `path` that merely
	 * holds on a REST URL, which the sender picks — the PHP twin's
	 */
	behindSignIn(rule, facts) {
		const prefix = Wordpress.#foldedPrefix(facts);
		const handled = Kernel.namesHandler(rule, facts);
		// whether any of the members holds on this request, the first that does ending the reading
		const holds = (members) => members.some((member) => Kernel.condition(member, facts, handled) !== null);
		
		return (Array.isArray(rule?.conditions) ? rule.conditions : []).some((entry) => {
			if ((entry !== null && typeof entry === 'object' && Object.hasOwn(entry, GROUP_ANY)) === false) {
				return Wordpress.signsInFirst(entry, prefix);
			}
			const members = (Array.isArray(entry[GROUP_ANY]) ? entry[GROUP_ANY] : []).map((member) => (member !== null && typeof member === 'object' ? member : {}));
			const naming = members.filter((member) => Wordpress.signsInFirst(member, prefix));
			const other = members.filter((member) => Wordpress.signsInFirst(member, prefix) === false);
			
			// the naming members first: a group none of them holds in costs no read of the others
			return naming.length > 0 && holds(naming) && holds(other) === false;
		});
	}
	
	/**
	 * Whether one condition names a handler WordPress signs the caller in for first (behindSignIn()): it reads `rest`,
	 * `xmlrpc` or `xmlrpc:<path>`; names rest_route by a test that is no `not_` test; or is a `path` naming the REST
	 * prefix (`prefix`, lower case bytes with its leading slash) by a test that names a value, a regex read without its
	 * backslashes (`^/wp\-json/`) — the PHP twin's
	 */
	static signsInFirst(condition, prefix) {
		const target = String(condition?.target ?? '');
		const test = String(condition?.test ?? '');
		if (target === 'rest' || target === 'xmlrpc' || target.startsWith('xmlrpc:')) {
			return true;
		}
		if (Wordpress.ROUTE_TARGETS.includes(target)) {
			return test.startsWith('not_') === false;
		}
		if (target !== 'path' || Wordpress.NAMING_TESTS.includes(test) === false) {
			return false;
		}
		
		// a path under the prefix, or the prefix itself (the index route)
		return (Array.isArray(condition.value) ? condition.value : [condition.value]).some((value) => {
			const bytes = typeof value === 'string' ? Facts.bytes(value) : '';
			const path = asciiLower(test === 'regex' ? bytes.replaceAll('\\', '').replace(/\$+$/, '') : bytes);
			
			return path.includes(`${prefix}/`) || path.endsWith(prefix);
		});
	}
	
	/**
	 * Whether WordPress hands the request to a REST handler whatever script the path names (a module's optional
	 * routesElsewhere()): it reads a REST route of it (routes()), so no sign-in path passes it
	 */
	routesElsewhere(facts) {
		return Wordpress.routes(facts).length > 0;
	}
	
	/** the route WordPress's REST server matched, where the host handed it (OPTION_ROUTE); null off a dispatch */
	static matched(facts) {
		const route = facts.options[Wordpress.OPTION_ROUTE];
		
		return typeof route === 'string' ? route : null;
	}
	
	/** a REST prefix without its slashes, as bytes; none is WordPress's default, wp-json */
	static restPrefixOf(prefix) {
		const trimmed = Facts.bytes(prefix).replace(/^\/+|\/+$/g, '');
		
		return trimmed === '' ? 'wp-json' : trimmed;
	}
	
	/** the REST prefix the host named in Facts' options (OPTION_REST_PREFIX), without its slashes; a scalar read as the PHP twin casts one */
	static restPrefix(facts) {
		const prefix = facts.options[Wordpress.OPTION_REST_PREFIX];
		const scalar = typeof prefix === 'boolean' ? (prefix ? '1' : '') : (typeof prefix === 'string' || typeof prefix === 'number' ? String(prefix) : '');
		
		return Wordpress.restPrefixOf(scalar);
	}
	
	/** the REST prefix as a path reads it, `/` first and ASCII folded: once a request, whichever rule asks */
	static #foldedPrefix(facts) {
		return facts.kept('wordpress:restPrefix', () => asciiLower(`/${Wordpress.restPrefix(facts)}`));
	}
	
	/** each path condition's values as namesHandler() reads them (#foldedPaths()), kept while the condition lives */
	static #paths = new WeakMap();
	
	/** a path condition's values as bytes, their ASCII case folded: once while the condition lives */
	static #foldedPaths(member) {
		let paths = Wordpress.#paths.get(member);
		if (paths === undefined) {
			const values = Array.isArray(member.value) ? member.value : [member.value];
			paths = values.map((value) => asciiLower(typeof value === 'string' ? Facts.bytes(value) : ''));
			Wordpress.#paths.set(member, paths);
		}
		
		return paths;
	}
	
	/**
	 * Whether WordPress reads a body of this content type as JSON: WP_REST_Request::get_content_type()'s value — cut at a
	 * `;` past the first byte, lower case, holding a `/`, trimmed — through wp_is_json_media_type()'s pattern, its `\s`
	 * spelled as the bytes PCRE's is
	 */
	static jsonMediaType(contentType) {
		const text = String(contentType ?? '');
		// WordPress tests strpos() for truth: a `;` as the first byte cuts nothing
		const value = asciiLower(text.indexOf(';') > 0 ? text.slice(0, text.indexOf(';')) : text);
		
		return value.includes('/') && /(^|[\t\n\v\f\r ]|,)application\/([\w!#$&-^.+]+\+)?json(\+oembed)?($|[\t\n\v\f\r ]|;|,)/i.test(phpTrim(value));
	}
	
	/**
	 * A batch item's path as serve_batch_request_v1() reads it, through wp_parse_url(): PHP's parse_url() behind a
	 * placeholder scheme for a path from `//`, behind a placeholder authority too for one from `/`, else as sent — so a
	 * scheme and an authority before the path (`http://h/ns/r`, `//h/ns/r`, `http:/ns/r`, `h:80/ns/r`) are dropped, the
	 * fragment too, and each control byte reads as `_`. [route, query or null], in the item's own text; null when
	 * WordPress refuses the path, or when the route it reads lacks the leading slash every route has, so that no route
	 * matches it
	 */
	static itemPath(path) {
		const sent = String(path);
		// wp_parse_url()'s placeholders: parse_url() alone refuses `/a:80` and `//h/a:65536`, which WordPress routes
		const url = sent.startsWith('//') ? `placeholder:${sent}` : (sent.startsWith('/') ? `placeholder://placeholder${sent}` : sent);
		const at = Wordpress.#pathAt(url);
		// a path parse_url() refuses is an error to WordPress, and a route without its leading slash (below) matches none
		if (at === null) {
			return null;
		}
		// parse_url(): the fragment from the first `#`, the query from the first `?` before it
		const [rest] = url.slice(at).replace(/[\x00-\x1f\x7f]/g, '_').split('#', 1);
		const mark = rest.indexOf('?');
		const route = mark === -1 ? rest : rest.slice(0, mark);
		
		return route.startsWith('/') ? [route, mark === -1 ? null : rest.slice(mark + 1)] : null;
	}
	
	/**
	 * Where PHP's parse_url() (php_url_parse_ex2()) starts a URL's path, past the scheme and the authority it reads:
	 * the end for none, null when it refuses the URL. wp_parse_url() never hands it one that starts with `/`, so its
	 * branches for a URL from `//` are left out
	 */
	static #pathAt(url) {
		const end = url.length;
		const colon = url.indexOf(':');
		// no colon: all of it is the path
		if (colon === -1) {
			return 0;
		}
		const scheme = /^[A-Za-z0-9+.-]+$/.test(url.slice(0, colon));
		const query = url.search(/[?#]/);
		// a colon first is a port's
		let port = colon === 0;
		let host = 0;
		if (colon > 0 && scheme === false) {
			// no scheme, but a colon before the query and the fragment with more after it may be a host's port
			if (colon + 1 === end || (query !== -1 && query < colon)) {
				return 0;
			}
			port = true;
		} else if (colon > 0) {
			if (colon + 1 === end) {
				// the scheme alone
				return end;
			}
			if (url[colon + 1] !== '/') {
				// `a.com:80` is a host and its port, `mailto:x` a scheme and its path
				const digits = /^\d*/.exec(url.slice(colon + 1))[0].length;
				if ((colon + 1 + digits !== end && url[colon + 1 + digits] !== '/') || digits > 5) {
					return colon + 1;
				}
				port = true;
			} else if (url[colon + 2] !== '/') {
				// `scheme:/path`
				return colon + 1;
			} else if (url.slice(0, colon).toLowerCase() === 'file' && url[colon + 3] === '/') {
				// file:/// is a path, file:///c:/ a Windows drive's
				return url[colon + 5] === ':' ? colon + 4 : colon + 3;
			} else {
				// `scheme://` opens the authority
				host = colon + 3;
			}
		}
		if (port) {
			// one to five digits up to a `/` or the end are a port, none at the very end is refused
			const digits = /^\d{0,6}/.exec(url.slice(colon + 1))[0].length;
			if (digits === 0 || digits > 5 || (colon + 1 + digits !== end && url[colon + 1 + digits] !== '/')) {
				return digits === 0 && colon + 1 === end ? null : 0;
			}
			// a `/` before the colon ends the host before its port, which is read here alone
			if (Number(url.slice(colon + 1, colon + 1 + digits)) > 65535) {
				return null;
			}
		}
		// the authority runs to the next `/`, `?` or `#`; a user and a password end at its last `@`
		const stop = url.slice(host).search(/[/?#]/) === -1 ? end : host + url.slice(host).search(/[/?#]/);
		const user = url.lastIndexOf('@', stop - 1);
		host = user >= host ? user + 1 : host;
		// the port after the last `:`, unless a bracketed IPv6 address is all of it
		const last = url[host] === '[' && url[stop - 1] === ']' ? -1 : url.lastIndexOf(':', stop - 1);
		const named = last >= host ? last : stop;
		if (named < stop) {
			const text = url.slice(named + 1, stop);
			// strtol(): spaces, a sign, then digits, whatever follows them; PHP counts the port's length in UTF-8 bytes
			const read = /^[\t\n\v\f\r ]*([+-]?\d+)/.exec(text);
			if (Buffer.byteLength(text, 'utf8') > 5 || (text !== '' && (read === null || Number(read[1]) < 0 || Number(read[1]) > 65535))) {
				return null;
			}
		}
		
		// a host of one byte at least
		return named - host < 1 ? null : stop;
	}
	
	/**
	 * A batch's sub-request as its route's handler sees it: its method, its route (itemPath()) under this site's REST
	 * prefix with its query beside the path as the item sent it, each as its UTF-8 bytes as PHP holds the item's text,
	 * its query's parameters as PHP's parse_str() reads them (parseStr()), its body as the form and the JSON, its headers
	 * — and the batch's caller, whom WordPress runs every sub-request as (Facts' derived()). Null for an item that runs
	 * nothing (itemPath())
	 */
	static subRequest(facts, method, path, body, headers) {
		const item = Wordpress.itemPath(path);
		if (item === null) {
			return null;
		}
		const route = utf8Bytes(item[0]);
		const raw = item[1] === null ? null : utf8Bytes(item[1]);
		// WordPress's empty(): a query of '' or '0' sets no parameter
		const [query, cut] = raw === null || raw === '' || raw === '0' ? [{}, false] : Wordpress.parsePairs(raw);
		const names = {};
		for (const [name, value] of Object.entries(headers ?? {})) {
			// WordPress keeps a header by its name with `-` and `_` as one, a later such name in an earlier one's place, and reads
			// its values joined with `,` (WP_REST_Request::get_header()): each a scalar as PHP writes it, anything else empty
			const values = Array.isArray(value) ? value : (value !== null && typeof value === 'object' ? Object.values(value) : [value]);
			own(names, asciiLower(name).replaceAll('_', '-'),
				utf8Bytes(values.map((one) => (typeof one === 'string' ? one : (typeof one === 'number' ? String(one) : (one === true ? '1' : '')))).join(',')));
		}
		
		// the item's path as the batch sent it is the URI a payload rule reads decoded whole; at a dispatch the item is routed on that
		// path, not on the batch's route; a kernel older than derived()'s last arguments ignores them
		const sub = facts.derived(String(method).toUpperCase(), `/${Wordpress.restPrefix(facts)}${route}${raw === null ? '' : `?${raw}`}`, query, body, body, names,
			`/${Wordpress.restPrefix(facts)}${utf8Bytes(path)}`, {[Wordpress.OPTION_ROUTE]: null, [Wordpress.OPTION_METHODS]: null});
		// the parameters past the pairs read: what a site that reads more hands the item's handler of them is not known
		sub.queryCut = cut;
		
		return sub;
	}
	
	/**
	 * A query's bytes as PHP's parse_str() reads them (php_default_treat_data(), php_register_variable_ex()): split at
	 * `&`, an empty pair skipped, MAX_INPUT_VARS pairs at most (#readPairs()); a name and a value URL-decoded with `+` a space, the name
	 * ending at a NUL and without its leading spaces; up to the name's first `[` a space or a dot is `_`; each `[key]` a
	 * level down, `[]` and `[ ]` the next index, a canonical integer key an integer one; past MAX_INPUT_NESTING levels
	 * the whole name dropped; after a `]` anything but a `[` ignored; a `[` never closed on the first level is `_`, the
	 * rest of the name kept with its spaces, dots and `[`s as `_`, deeper it ends the name. Keys and values as text, as
	 * the bags hold them; insertion order is not kept for integer keys, which JavaScript lists first
	 */
	static parseStr(raw) {
		return Wordpress.parsePairs(raw)[0];
	}
	
	/**
	 * A Cookie header as PHP fills $_COOKIE from it (php_default_treat_data()): the header ends at a NUL and splits at
	 * `;`; a name loses the white space before it and is filed as a parameter's is (`.` and a space `_`, `a[b]`
	 * nested) without being URL-decoded; a value is URL-decoded byte by byte, a `+` kept and a `%` that begins no
	 * escape kept; the first cookie of a top-level name stays. Every cookie is read, as a site with max_input_vars
	 * raised reads them
	 */
	static cookies(header) {
		const end = header.indexOf('\0');
		const pairs = (end === -1 ? header : header.slice(0, end)).split(';').map((pair) => pair.replace(/^[ \t\n\v\f\r]+/, ''));
		
		return Wordpress.#filed(pairs, true)[0];
	}
	
	/**
	 * parseStr()'s fields, and the pairs it did not read — those past the ones PHP reads as it ships (#readPairs()),
	 * and from the first that ends past `most` bytes on — kept as sent to be asked (Tail), false where it read them
	 * all. A site whose max_input_vars is raised reads on, and a parameter among those pairs is another's last value
	 * or one the first pairs never had: the tail reads it when a rule asks (Tail's fields()). A site that lowered it
	 * reads fewer, and one whose PHP keeps a name another refuses (#refused()) files that pair: where a pair read
	 * took an earlier one's place, or its name was refused, the pairs are kept too though all were read, and the
	 * tail reads the values such a site holds (Tail's `complete`). A parameter no such pair names reads the same on
	 * every site. The input ends at its first NUL, as it does to PHP's query reader and to
	 * parse_str(); `whole` for a POST body, which PHP's reader reads to its end, only a pair's name ending at a NUL
	 *
	 * @returns {[object, false|object]}
	 */
	static parsePairs(raw, whole = false, most = Infinity) {
		const end = whole ? -1 : raw.indexOf('\0');
		const input = end === -1 ? raw : raw.slice(0, end);
		const [pairs, rest] = Wordpress.#readPairs(input, most, whole);
		const [fields, doubled] = Wordpress.#filed(pairs);
		
		return [fields, rest === input.length && doubled === null ? false : new Wordpress.Tail(input, rest, most, doubled)];
	}
	
	/**
	 * The fields PHP makes of pairs, each as sent, filed one after the other (#file()), and the top-level keys under
	 * which one of them took an earlier one's place or had a name PHP refuses — '' among them where the key is not
	 * told — null for none
	 *
	 * @returns {[object, Set<string>|null]}
	 */
	static #filed(pairs, cookie = false) {
		const top = {};
		// PHP's next free index of each array
		const next = new WeakMap();
		let doubled = null;
		for (const pair of pairs) {
			if (Wordpress.#file(top, next, pair, cookie) !== false) {
				// the key the pair files under, read off the pair filed alone
				const alone = {};
				Wordpress.#file(alone, new WeakMap(), pair, cookie, null, true);
				doubled ??= new Set();
				doubled.add(Object.keys(alone)[0] ?? '');
			}
		}
		
		return [top, doubled];
	}
	
	/** a key as PHP holds it in an array: an integer one moves the array's next free index (`next`) past itself */
	static #key(next, node, name) {
		const integer = Wordpress.#phpIntKey(name);
		if (integer !== null && (next.has(node) === false || integer >= next.get(node))) {
			next.set(node, integer + 1n);
		}
		
		return integer === null ? name : String(integer);
	}
	
	/** the key PHP appends a value under (`a[]`) */
	static #appended(next, node) {
		return Wordpress.#key(next, node, String(next.get(node) ?? 0n));
	}
	
	/**
	 * One pair filed into `top` as PHP's php_register_variable_ex() files it (parseStr()); `cookie` for a pair of a
	 * Cookie header, whose name is not URL-decoded, whose value keeps its `+`, and whose top-level name once set stays
	 * as it is. A name PHP refuses (#refused()) files nothing, unless `lenient`: an earlier PHP's reading, which
	 * files it. Whether the pair took the place of a value an earlier one set, null where its name was refused;
	 * `path`, a list handed in, takes the keys the value was filed under, none where nothing was filed
	 *
	 * @returns {boolean|null}
	 */
	static #file(top, next, pair, cookie = false, path = null, lenient = false) {
		const text = Wordpress.#utf8;
		const at = pair.indexOf('=');
		const sent = at === -1 ? pair : pair.slice(0, at);
		const decoded = cookie ? sent : Wordpress.#decoded(sent);
		// the name is a C string to PHP: it ends at its first NUL
		const ended = decoded.includes('\0') ? decoded.split('\0')[0] : decoded;
		const name = ended.charCodeAt(0) === 0x20 ? ended.replace(/^ +/, '') : ended;
		const open = name.indexOf('[');
		const base = (open === -1 ? name : name.slice(0, open)).replace(/[ .]/g, '_');
		if (base === '') {
			return false;
		}
		if (lenient === false && Wordpress.#refused(base, name)) {
			return null;
		}
		const value = text(at === -1 ? '' : (cookie ? Facts.decodeOnce(pair.slice(at + 1)) : Wordpress.#decoded(pair.slice(at + 1))));
		let replaced = false;
		let node = top;
		// the key the value goes under in `node`, null for its next index
		let index = base;
		let bracket = open;
		for (let level = 1; bracket !== -1; level++) {
			if (level > Wordpress.MAX_INPUT_NESTING) {
				const dropped = Wordpress.#key(next, top, text(base));
				replaced = Object.hasOwn(top, dropped);
				delete top[dropped];
				index = undefined;
				path?.splice(0);
				break;
			}
			const start = bracket + 1;
			const blank = name[start] === ' ' && name[start + 1] === ']';
			const close = name[start] === ']' || blank ? (blank ? start + 1 : start) : name.indexOf(']', start);
			if (close === -1) {
				// a `[` never closed: an underscore on the first level, where the rest of the name stays, the name's end below it
				if (level === 1) {
					index = `${base}_${name.slice(start).replace(/[ .[]/g, '_')}`;
					if (lenient === false && Wordpress.#refused(index, name)) {
						return null;
					}
				}
				break;
			}
			// a level down: the array under `index`, made in place of what is no array
			const down = index === null ? Wordpress.#appended(next, node) : Wordpress.#key(next, node, text(index));
			if (Object.hasOwn(node, down) === false || node[down] === null || typeof node[down] !== 'object') {
				replaced = replaced || Object.hasOwn(node, down);
				own(node, down, {});
			}
			path?.push(down);
			node = node[down];
			index = name[start] === ']' || blank ? null : name.slice(start, close);
			bracket = name[close + 1] === '[' ? close + 1 : -1;
		}
		if (index === undefined) {
			return replaced;
		}
		const under = index === null ? Wordpress.#appended(next, node) : Wordpress.#key(next, node, text(index));
		if (Object.hasOwn(node, under)) {
			// PHP keeps the first cookie of a name
			if (cookie && node === top) {
				return replaced;
			}
			replaced = true;
		}
		path?.push(under);
		own(node, under, value);
		
		return replaced;
	}
	
	/** the prefixes of a cookie a browser binds to its host or to HTTPS */
	static #BOUND_PREFIXES = ['__Host-', '__Secure-'];
	
	/**
	 * Whether PHP refuses a name: one that begins as such a cookie's only once its `.`, space or unclosed `[` was made
	 * a `_` (`mangled`), and not as PHP read it (`name`) — nobody sets the bound cookie's value under another spelling
	 *
	 * @returns {boolean}
	 */
	static #refused(mangled, name) {
		return Wordpress.#BOUND_PREFIXES.some((prefix) => mangled.startsWith(prefix) && name.startsWith(prefix) === false);
	}
	
	/**
	 * Values filed so that none takes another's place, each `[name as sent, the keys a site filed it under (#file()'s
	 * `path`), value]`: one bag for each name as sent, every value under its own keys, and where several values were
	 * filed under the same keys the list of them, each once, in the one's place — read as a bag's values are, every
	 * one of them (Kernel.pick())
	 *
	 * @returns {object[]}
	 */
	static #apart(filed) {
		const bags = new Map();
		for (const [name, path, value] of filed) {
			if (bags.has(name) === false) {
				bags.set(name, {});
			}
			// one name files every value at the same depth: no value stands where an array goes
			let node = bags.get(name);
			const last = path.length - 1;
			for (let at = 0; at < last; at++) {
				if (Object.hasOwn(node, path[at]) === false) {
					own(node, path[at], {});
				}
				node = node[path[at]];
			}
			if (Object.hasOwn(node, path[last]) === false) {
				own(node, path[last], new Set());
			}
			node[path[last]].add(value);
		}
		// the values under the same keys: the one, or the list of them
		const listed = (node) => {
			for (const key of Object.keys(node)) {
				if (node[key] instanceof Set) {
					own(node, key, node[key].size === 1 ? [...node[key]][0] : [...node[key]]);
				} else {
					listed(node[key]);
				}
			}
		};
		const apart = [...bags.values()];
		apart.forEach(listed);
		
		return apart;
	}
	
	/**
	 * The pairs parsePairs() reads of an input, each as sent, and where the ones it does not read begin (the input's
	 * length where it reads all), each ending within `most` bytes — a pair the bytes read end in is not read in part,
	 * and none behind it is read. A query's reader, and parse_str(), skip an empty pair and read MAX_INPUT_VARS; the
	 * reader that fills $_POST (`whole`) counts an empty pair as one read and stops behind one pair more
	 *
	 * @returns {[string[], number]}
	 */
	static #readPairs(input, most, whole = false) {
		const limit = Wordpress.MAX_INPUT_VARS + (whole ? 1 : 0);
		const pairs = [];
		let at = 0;
		let counted = 0;
		for (;;) {
			if (at >= input.length) {
				return [pairs, input.length];
			}
			const found = input.indexOf('&', at);
			const end = found === -1 ? input.length : found;
			if (end === at && whole === false) {
				at++;
				continue;
			}
			if (counted === limit || end > most) {
				return [pairs, at];
			}
			counted++;
			if (end > at) {
				pairs.push(input.slice(at, end));
			}
			at = Math.min(end + 1, input.length);
		}
	}
	
	/** a name or a value as sent, URL-decoded with `+` a space: bytes */
	static #decoded(bytes) {
		return Facts.decodeOnce(bytes.includes('+') ? bytes.replace(/\+/g, ' ') : bytes);
	}
	
	/** bytes as the text the bags hold */
	static #utf8(bytes) {
		// ASCII is its own text: the pairs of a long form are not each copied through a buffer
		return /^[\x00-\x7f]*$/.test(bytes) ? bytes : Buffer.from(bytes, 'latin1').toString('utf8');
	}
	
	/**
	 * A pattern for the names, as sent, that PHP files under a top-level key (parsePairs()), or under a key that begins
	 * with it (`open`), read from where a name begins; null where no name can be. Each byte of the key as itself or
	 * percent-encoded — `&`, `=` and `+` encoded only, a `%` not before two hex digits — and a `_` also as
	 * the dot or the space PHP makes one of. Then the name ends, or a bracket follows. And once more for each `_` an
	 * unclosed `[` may have made: the `[` behind a base, the rest of the key with a `[` for a `_` too, and no `]` up
	 * to the name's end
	 */
	static #spelled(key, open) {
		const bytes = [...Buffer.from(key, 'utf8')];
		// PHP leaves no space, dot, `[` or NUL in a key
		if (bytes.some((byte) => [0x00, 0x20, 0x2e, 0x5b].includes(byte))) {
			return null;
		}
		// the pattern grows with the key's length times its `_`s: a key wider than any parameter's is asked of every name
		if (bytes.length > Wordpress.#KEY_BYTES || bytes.filter((byte) => byte === 0x5f).length > Wordpress.#KEY_UNDERSCORES) {
			return Wordpress.#ANY_NAME;
		}
		const hex = (byte) => `%${[...byte.toString(16).padStart(2, '0')].map((digit) => (/[a-f]/.test(digit) ? `[${digit}${digit.toUpperCase()}]` : digit)).join('')}`;
		const sent = (byte) => {
			const literal = String.fromCharCode(byte);
			if (literal === '%') {
				return '(?:%(?![0-9A-Fa-f]{2})|%25)';
			}
			
			return '&=+'.includes(literal) ? hex(byte) : `(?:${literal.replace(/[\\^$.*?()[\]{}|/-]/g, '\\$&')}|${hex(byte)})`;
		};
		// a `_` at the name's start is no space, which PHP drops there; in a base no `[`, which ends it
		const first = '(?:[_.]|%5[Ff]|%2[Ee])';
		const based = '(?:[_. +]|%5[Ff]|%2[Ee]|%20)';
		const bracketed = '(?:[_. +[]|%5[Ff]|%2[Ee]|%20|%5[Bb])';
		const base = (to) => bytes.slice(0, to).map((byte, at) => (byte === 0x5f ? (at === 0 ? first : based) : sent(byte))).join('');
		const ways = [base(bytes.length) + (open ? '' : '(?=[=&[\\0]|%5[Bb]|%00|$)')];
		// the name's end, and no `]` before it
		const unclosed = open ? '(?!(?:(?!%00)[^&=\\0])*?(?:\\]|%5[Dd]))' : '(?=[=&\\0]|%00|$)';
		bytes.forEach((byte, at) => {
			if (byte === 0x5f && at > 0 && bytes.includes(0x5d, at) === false) {
				const rest = bytes.slice(at + 1).map((one) => (one === 0x5f ? bracketed : sent(one))).join('');
				ways.push(`${base(at)}(?:\\[|%5[Bb])${rest}${unclosed}`);
			}
		});
		
		return ways.join('|');
	}
	
	/** such a pattern for every name PHP keeps: a first byte that neither ends the name nor opens a bracket */
	static #ANY_NAME = '(?![=&+ \\0[]|%00|%20|%5[Bb]|$)';
	
	/** the widest key #spelled() writes a pattern for: its bytes, its `_`s */
	static #KEY_BYTES = 255;
	
	static #KEY_UNDERSCORES = 16;
	
	/** the spaces before a name that a pattern steps over: one that steps over any run overflows the engine's stack on a long one */
	static #SPACES = 1024;
	
	/** the pairs of one top-level key a tail files when a rule asks of it (Tail's fields()): past them the key is unread */
	static KEY_PAIRS = 100000;
	
	/**
	 * The pairs of a query or a form that were not read (parsePairs()), as sent: asked whether a parameter is among
	 * them (names()), read for one a rule asks of (fields()), and read as text for a rule on the whole body (text()).
	 * Nothing of them is decoded until asked. `input` is what they end, from `from` on; a pair that ends past `most`
	 * bytes is decoded only for the parameter a rule asks of, and within as many bytes. `doubled`, the top-level keys
	 * under which a pair read took an earlier one's place or had a name PHP refuses (#filed()): fields() then reads
	 * the pairs read too
	 */
	static Tail = class {
		#raw;
		
		#input;
		
		#from;
		
		/** where the pairs that end past the bytes read begin: the input's length for none */
		#past;
		
		/** the bytes read: the most a parameter's pairs past them may come to and be read */
		#most;
		
		/** the top-level keys under which a pair before `from` took an earlier one's place or had a name PHP refuses; null for none */
		#doubled;
		
		/** what names() answered, by the name asked */
		#known = new Map();
		
		/** what fields() answered, by the name asked */
		#read = new Map();
		
		#lines = null;
		
		/** where the names behind more than #SPACES spaces begin in a stretch of the input, once looked for in each */
		#spaced = new Map();
		
		constructor(input, from = 0, most = Infinity, doubled = false) {
			this.#input = input;
			this.#from = from;
			this.#most = most;
			this.#doubled = doubled instanceof Set ? doubled : null;
			this.#raw = input.slice(from);
			// the pair behind the last `&` within the bytes read ends past them
			this.#past = input.length <= most ? input.length : input.lastIndexOf('&', most) + 1;
		}
		
		/**
		 * Whether every pair was read, so that nothing here is unread: the tail holds only what a site that reads
		 * fewer pairs, or files a refused name, has of them (fields(), text()); it names no parameter (names())
		 */
		get complete() {
			return this.#from === this.#input.length;
		}
		
		/**
		 * Whether a pair files a value under a top-level key: the key given, every key that begins with it where it
		 * ends in `*`, any key for '' — as Kernel.pick() reads a bag's first segment. A search that cannot be run
		 * says nothing of what is there: the key may be
		 */
		names(name) {
			const asked = String(name);
			if (this.#known.has(asked) === false) {
				const key = asked.replace(/\*+$/, '');
				// U+FFFD is what a key holds for bytes that are no UTF-8, and no spelling says which they were: any name may be it
				const ways = key === '' || key.includes('\ufffd') ? Wordpress.#ANY_NAME : Wordpress.#spelled(key, key !== asked);
				let found = true;
				try {
					found = ways !== null && this.#found(ways, this.#raw, 'kept');
				} catch {
					found = true;
				}
				this.#known.set(asked, found);
			}
			
			return this.#known.get(asked);
		}
		
		/**
		 * What a site may hold of a top-level key the pairs kept name (names()'s keys): null where the pairs that
		 * name it and end past the bytes read come to more bytes than were read, where more than KEY_PAIRS pairs
		 * name it, or where the search cannot be run; else a list, empty where no pair kept names it. First the
		 * fields of every pair that names it, the ones read before included, as a site that reads all of them holds
		 * them. Where a pair takes the place of an earlier value, the pairs' own fields follow, one bag for each
		 * name as sent, its value the list of those sent under it where they are several: a site reads as many pairs
		 * as its max_input_vars says, more or fewer than PHP ships with, so a value a later pair replaces is one some
		 * site hands its handler. Where PHP refuses a pair's name (#refused()), the fields of a PHP that files it
		 * come before those
		 *
		 * @returns {object[]|null}
		 */
		fields(name) {
			const asked = String(name);
			if (this.#read.has(asked) === false) {
				let read = null;
				try {
					read = this.#fieldsOf(asked);
				} catch {
					read = null;
				}
				this.#read.set(asked, read);
			}
			
			return this.#read.get(asked);
		}
		
		/** fields(), computed */
		#fieldsOf(asked) {
			const key = asked.replace(/\*+$/, '');
			const open = key !== asked;
			// every pair was read, and none under this key replaced another: the fields read are all a site holds of it
			if (this.complete && this.#doubles(key, open) === false) {
				return [];
			}
			const ways = key === '' || key.includes('\ufffd') ? Wordpress.#ANY_NAME : Wordpress.#spelled(key, open);
			if (ways === null) {
				return [];
			}
			// a pair past the bytes read names the key: those are read too, while they come to no more bytes than were read
			const far = this.#past < this.#input.length && this.#found(ways, this.#input.slice(this.#past), 'past');
			const [within, stretch] = far ? [this.#input, 'whole'] : [this.#input.slice(0, this.#past), 'within'];
			// where each pair that names the key begins and ends
			const spans = [];
			// the bytes of those that end past the bytes read
			let beyond = 0;
			const span = (at) => {
				const found = within.indexOf('&', at);
				const end = found === -1 ? within.length : found;
				spans.push([at, end]);
				beyond+= at >= this.#past ? end - at : 0;
				
				return end;
			};
			const named = new RegExp(`(?:^|&)(?:[+ ]|%20){0,${Wordpress.#SPACES}}(?:${ways})`, 'g');
			for (let match = named.exec(within); match !== null; match = named.exec(within)) {
				const end = span(match.index + (within.charCodeAt(match.index) === 0x26 ? 1 : 0));
				// a key no site files in so many pairs, or in so many bytes past the cap, is left unread: the work is bounded
				if (spans.length > Wordpress.KEY_PAIRS || beyond > this.#most) {
					return null;
				}
				// on from the pair's end, and past a match of no length
				named.lastIndex = Math.max(end, match.index + 1);
			}
			// a name behind a longer run of spaces is read where the run ends
			const behind = new RegExp(`(?:${ways})`, 'y');
			let sorted = true;
			for (const at of this.#behindSpaces(within, stretch)) {
				behind.lastIndex = at;
				if (behind.test(within)) {
					span(at);
					sorted = false;
				}
			}
			if (spans.length > Wordpress.KEY_PAIRS || beyond > this.#most) {
				return null;
			}
			if (sorted === false) {
				spans.sort((one, other) => one[0] - other[0]);
			}
			// whether a pair past the ones read names the key: a site that reads on files them all
			const unread = spans.some(([at]) => at >= this.#from);
			if (unread === false && this.#doubles(key, open) === false) {
				return [];
			}
			// the pairs filed one after the other, each with the keys a site that reads this far files it under and its value there
			const filing = (lenient) => {
				const all = {};
				const next = new WeakMap();
				const kept = [];
				let replaced = false;
				let refused = false;
				for (const [at, end] of spans) {
					const pair = within.slice(at, end);
					const path = [];
					const took = Wordpress.#file(all, next, pair, false, path, lenient);
					if (path.length > 0) {
						const named = pair.indexOf('=');
						kept.push([named === -1 ? pair : pair.slice(0, named), path, path.reduce((node, key) => node[key], all)]);
					}
					replaced = replaced || took === true;
					refused = refused || took === null;
				}
				
				return [all, kept, replaced, refused];
			};
			const [all, kept, replaced, refused] = filing(false);
			const bags = unread ? [all] : [];
			if (refused) {
				// a PHP that keeps the refused name files every pair: its fields, and each of its values apart
				const [older, every] = filing(true);
				
				return [...bags, older, ...Wordpress.#apart(every)];
			}
			
			return replaced ? [...bags, ...Wordpress.#apart(kept)] : bags;
		}
		
		/**
		 * Whether a pair read took an earlier one's place, or had a refused name, under a top-level key asked — one
		 * that begins with it where `open`, any for '' and for a key whose bytes are no UTF-8 — or under a key not told
		 */
		#doubles(key, open) {
			if (this.#doubled === null) {
				return false;
			}
			if (this.#doubled.has('') || key === '' || key.includes('\ufffd')) {
				return true;
			}
			
			return open ? [...this.#doubled].some((one) => one.startsWith(key)) : this.#doubled.has(key);
		}
		
		/** whether a pair's name in `raw` is one the pattern reads, behind the spaces PHP drops before a name */
		#found(ways, raw, stretch) {
			if (new RegExp(`(?:^|&)(?:[+ ]|%20){0,${Wordpress.#SPACES}}(?:${ways})`).test(raw)) {
				return true;
			}
			// a name behind a longer run of spaces is read where the run ends
			const named = new RegExp(`(?:${ways})`, 'y');
			
			return this.#behindSpaces(raw, stretch).some((at) => {
				named.lastIndex = at;
				
				return named.test(raw);
			});
		}
		
		/** where each name behind more than #SPACES spaces begins in a stretch of the input: the runs stepped over once, for every name asked */
		#behindSpaces(raw, stretch) {
			if (this.#spaced.has(stretch) === false) {
				const run = new RegExp(`(?:^|&)(?:[+ ]|%20){${Wordpress.#SPACES + 1}}`, 'g');
				const begins = [];
				while (run.exec(raw) !== null) {
					let at = run.lastIndex;
					for (;;) {
						const code = raw.charCodeAt(at);
						if (code === 0x2b || code === 0x20) {
							at++;
						} else if (code === 0x25 && raw.startsWith('%20', at)) {
							at+= 3;
						} else {
							break;
						}
					}
					begins.push(at);
					run.lastIndex = at;
				}
				this.#spaced.set(stretch, begins);
			}
			
			return this.#spaced.get(stretch);
		}
		
		/**
		 * The pairs as `name=value` lines, as Facts.flatten() writes the fields read: the name as PHP reads it
		 * (parsePairs()) with its brackets as sent — `a[]` stays so, as its index is the count of the pairs a site
		 * read before it — the value decoded; a pair PHP drops left out, a repeated name once for each pair. Where a
		 * pair read took an earlier one's place (`doubled`) the pairs read are written too, so the value replaced
		 * is in the text. One pass over the bytes, as a pair costs a crafted body nothing to send; written once
		 */
		text() {
			if (this.#lines === null) {
				const sent = Buffer.from(this.#doubled !== null ? this.#input : this.#raw, 'latin1');
				const hex = (code) => (code >= 0x30 && code <= 0x39 ? code - 0x30 : ((code | 0x20) >= 0x61 && (code | 0x20) <= 0x66 ? (code | 0x20) - 0x57 : -1));
				// a pair grows by its `=` and its line's end at most
				const lines = Buffer.allocUnsafe(sent.length + (sent.length >> 1) + 2);
				let to = 0;
				let at = 0;
				while (at < sent.length) {
					const from = to;
					// where the name's first `[` is written: nothing is replaced past it
					let open = -1;
					// past a NUL, which ends the name, or in a name that has no base
					let over = false;
					for (; at < sent.length && sent[at] !== 0x26 && sent[at] !== 0x3d; at++) {
						if (over) {
							continue;
						}
						let byte = sent[at];
						if (byte === 0x2b) {
							byte = 0x20;
						} else if (byte === 0x25) {
							const high = hex(sent[at + 1]);
							const low = hex(sent[at + 2]);
							if (high !== -1 && low !== -1) {
								byte = high * 16 + low;
								at+= 2;
							}
						}
						if (byte === 0x00) {
							over = true;
						} else if (open !== -1) {
							lines[to++] = byte;
						} else if (byte === 0x5b) {
							// a name that begins with its bracket has no base: PHP drops it
							if (to === from) {
								over = true;
							} else {
								open = to;
								lines[to++] = byte;
							}
						} else if (byte !== 0x20 || to !== from) {
							// a space or a dot of the base is an underscore, a space before the name is dropped
							lines[to++] = byte === 0x20 || byte === 0x2e ? 0x5f : byte;
						}
					}
					if (to === from) {
						// no name: the pair is dropped with its value
						const next = sent.indexOf(0x26, at);
						at = next === -1 ? sent.length : next + 1;
						continue;
					}
					// the brackets as PHP reads them: each closed one a level, what follows a `]` but a `[` ignored
					for (let bracket = open; bracket !== -1;) {
						let close = bracket + 1;
						while (close < to && lines[close] !== 0x5d) {
							close++;
						}
						if (close === to) {
							// never closed: on the first level an underscore, as every space, dot and `[` behind it; deeper the name's end
							for (let one = bracket; bracket === open && one < to; one++) {
								if (lines[one] === 0x20 || lines[one] === 0x2e || lines[one] === 0x5b) {
									lines[one] = 0x5f;
								}
							}
							to = bracket === open ? to : bracket;
							break;
						}
						// `[ ]` is `[]` to PHP
						if (close === bracket + 2 && lines[bracket + 1] === 0x20) {
							lines.copyWithin(bracket + 1, close, to);
							to--;
							close--;
						}
						if (close + 1 < to && lines[close + 1] === 0x5b) {
							bracket = close + 1;
						} else {
							to = close + 1;
							break;
						}
					}
					lines[to++] = 0x3d;
					if (sent[at] === 0x3d) {
						for (at++; at < sent.length && sent[at] !== 0x26; at++) {
							let byte = sent[at];
							if (byte === 0x2b) {
								byte = 0x20;
							} else if (byte === 0x25) {
								const high = hex(sent[at + 1]);
								const low = hex(sent[at + 2]);
								if (high !== -1 && low !== -1) {
									byte = high * 16 + low;
									at+= 2;
								}
							}
							lines[to++] = byte;
						}
					}
					lines[to++] = 0x0a;
					at++;
				}
				// bytes that are no UTF-8 read as the bags hold them
				this.#lines = utf8Bytes(lines.toString('utf8', 0, to));
			}
			
			return this.#lines;
		}
	};
	
	/**
	 * The REST routes a request addresses, as WordPress finds them: the
	 * path's spelling decoded once and, when that differs, twice (WordPress
	 * matches a percent-encoded prefix on the decoded path and decodes the
	 * capture again), the same with what follows a raw `#` (WordPress's
	 * router cuts REQUEST_URI at the `?` alone, and nginx hands the `#` on),
	 * then both as sent — WordPress matches REQUEST_URI with its dot
	 * segments and slash runs unresolved, which the server resolves to find
	 * index.php — and Apache's reading (Facts' pathResolvedFirst()); each
	 * with PATH_INFO behind a script also decoded and cut at its first `?`,
	 * as WP::parse_request() cuts PATH_INFO, which the server decoded
	 * (/index.php/wp-json/fx/v1/save%3Fx runs /fx/v1/save); then the
	 * URI as sent (#sentSpellings()); each route also cut at its first
	 * newline, where WordPress's rewrite ends the route it captures
	 * (/%77p-json/fx/v1/save%0Ax runs /fx/v1/save); then
	 * `rest_route` from the query and the body. At a dispatch, the route WordPress's REST server matched (matched())
	 * alone, and it without one final newline — the PHP twin's routes()
	 */
	static routes(facts) {
		const matched = Wordpress.matched(facts);
		if (matched !== null) {
			// the route the handler runs for, whatever the URI spells
			return matched.endsWith('\n') ? [matched, matched.slice(0, -1)] : [matched];
		}
		const routes = [];
		const path = facts.path();
		// the path with its `#` tail: the first `?` of the URI as read is the raw one
		const tailed = Facts.normalPath(facts.uri.split('?')[0]);
		// both as sent: decoded once, nothing resolved
		const sent = facts.uri.split(/[?#]/)[0];
		const sentTailed = facts.uri.split('?')[0];
		const spellings = [path, Facts.decodeOnce(path), tailed, Facts.decodeOnce(tailed), sent, Facts.decodeOnce(sent), sentTailed, Facts.decodeOnce(sentTailed)];
		// Apache's reading, which resolves the path before it decodes it, where the kernel has it
		const first = typeof facts.pathResolvedFirst === 'function' ? facts.pathResolvedFirst() : '';
		if (first !== '') {
			spellings.push(first, Facts.decodeOnce(first));
		}
		for (const spelling of [...spellings]) {
			// WP::parse_request() cuts PATH_INFO, which the server hands it decoded, at its first `?`
			if (Wordpress.scriptOf(spelling) !== spelling) {
				spellings.push(Facts.decodeOnce(spelling).split('?')[0]);
			}
		}
		spellings.push(...Wordpress.#sentSpellings(facts));
		for (const spelling of spellings) {
			// the index rule `^wp-json/?$` matches before a final newline too
			for (const one of spelling.endsWith('\n') ? [spelling, spelling.slice(0, -1)] : [spelling]) {
				const route = Wordpress.routeIn(one, Wordpress.restPrefix(facts));
				if (route !== null && routes.includes(route) === false) {
					routes.push(route);
				}
			}
		}
		for (const route of [...routes]) {
			// the rewrite captures the route with `(.*)?`, whose `.` stops at a newline, then untrails it; a CR is a character to PHP's PCRE
			const cut = Wordpress.untrailed(route.split('\n')[0]);
			if (routes.includes(cut) === false) {
				routes.push(cut);
			}
		}
		// rest_route is a query var WP::parse_request() reads, from $_POST then $_GET, where the request may reach it
		// (frontController()); PHP fills $_POST on POST alone, and a batch's sub-request has no query vars of its own
		const bags = facts.outer === null && Wordpress.frontController(facts) ? (facts.method.toUpperCase() === 'POST' ? [facts.query, facts.form] : [facts.query]) : [];
		for (const bag of bags) {
			for (const value of Kernel.pick(bag, 'rest_route')) {
				// WordPress's empty(): '' and '0' address no route, and an untrailed '0' is the index
				if (value !== '' && value !== '0') {
					const route = Wordpress.untrailed(value);
					routes.push(route === '0' ? '/' : route);
				}
			}
		}
		// WordPress matches a route as `@^route$@i`, whose `$` ends before a final newline; not untrailed again, as WordPress does not
		for (const route of [...routes]) {
			const bare = route.endsWith('\n') ? route.slice(0, -1) : null;
			if (bare !== null && routes.includes(bare) === false) {
				routes.push(bare);
			}
		}
		
		return routes;
	}
	
	/**
	 * The path as the request sent it, never decoded, where Facts have it (sentUri()): WordPress matches its rewrite on
	 * REQUEST_URI as sent before it tries it decoded, and hands the route on so spelled, so /wp-json/fx/v1/file/a%2Fb runs
	 * a wildcard route on `a%2Fb` — cut at the first `?` as WordPress cuts it, and at a `#` too. A batch's item is routed
	 * on its path as wp_parse_url() reads it (itemPath()), never decoded either — the PHP twin's sentSpellings()
	 */
	static #sentSpellings(facts) {
		// Facts older than this module keep no URI as sent
		const raw = typeof facts.sentUri === 'function' ? facts.sentUri() : null;
		if (raw === null) {
			return [];
		}
		if (facts.outer !== null) {
			// subRequest() hands the item's path as sent behind the REST prefix, as its UTF-8 bytes: itemPath() reads the item's own text
			const prefix = `/${Wordpress.restPrefix(facts)}`;
			const item = raw.startsWith(prefix) ? Wordpress.itemPath(Buffer.from(raw.slice(prefix.length), 'latin1').toString('utf8')) : null;
			
			return item === null ? [] : [`${prefix}${utf8Bytes(item[0])}`];
		}
		
		return [...new Set([raw.split('?')[0], raw.split(/[?#]/)[0]])];
	}
	
	/**
	 * The sub-requests of a WordPress batch — a request to `/batch/v1` whose `requests` list them (#batchList()) —
	 * each as its route's handler sees it (subRequest(): POST when it names no method); none for an item that runs
	 * nothing, none for any other request, and none past BATCH_MAX (batchUnread())
	 *
	 * @returns {Facts[]}
	 */
	static batched(facts) {
		const list = Wordpress.#batchList(facts);
		// a list WordPress's own validation refuses runs nothing; an object's values are a list, as PHP's array_values() reads one
		if (list === null || typeof list !== 'object') {
			return [];
		}
		return Object.values(list).slice(0, facts.limits().batch_max)
			.filter((request) => request !== null && typeof request === 'object' && typeof request.path === 'string')
			// headers sent as a list are a PHP array all the same, keyed by their index
			.map((request) => Wordpress.subRequest(facts, typeof request.method === 'string' ? request.method : 'POST', request.path, request.body ?? null,
				request.headers !== null && typeof request.headers === 'object' ? request.headers : {}))
			.filter((sub) => sub !== null);
	}
	
	/**
	 * Whether a request may reach WP::parse_request(), where rest_route and the REST method override take effect: on
	 * every server but for a script of SCRIPTS_NO_ROUTER reached without PATH_INFO, in every reading of the path
	 * (readings()), and that the server says runs where Facts were given one (serverScript()). Such a script is one at
	 * the site's root, or one below it — a site at /blog — that the server says runs: Apache under WordPress's .htaccess
	 * runs a .php the site does not have as index.php, and nginx without fastcgi_split_path_info runs index.php for any
	 * path behind a `.php`, so a script's name alone tells nothing
	 */
	static frontController(facts) {
		// beside a kernel older than this module the server's script is unknown, and the path alone answers
		const ran = typeof facts.serverScript === 'function' ? facts.serverScript() : '';
		
		return Wordpress.readings(facts).some((path) => {
			const script = Wordpress.scriptOf(path);
			
			// PATH_INFO behind the script, a script that runs the router, or a listed one the server does not run (a deleted one runs index.php)
			return script !== path || Wordpress.noRouter(script, ran) === false || (ran !== '' && ran !== script);
		});
	}
	
	/**
	 * Whether a script is one of SCRIPTS_NO_ROUTER (frontController()): one at the site's root, or one under a home path
	 * that the server says runs (`ran`, Facts' serverScript()) — a suffix alone never, as a script a site lacks runs
	 * index.php, which the server then names
	 */
	static noRouter(script, ran) {
		return Wordpress.SCRIPTS_NO_ROUTER.some((listed) => script === listed || (ran === script && script.endsWith(listed)));
	}
	
	/**
	 * Whether a script a path names may run itself rather than WordPress's front controller, in any reading of it or as
	 * the server says (scripts()): a `.php` other than index.php, which runs as sent where the site has it and the
	 * server splits PATH_INFO off, and anything under wp-content/, wp-admin/ or wp-includes/, whose index.php — named,
	 * or a folder's — is no front controller; `$` read as PCRE reads it, the PHP twin's
	 */
	static scriptMayRun(facts) {
		return Wordpress.scripts(facts)
			.some((script) => (/\.php\n?$/i.test(script) && /(^|\/)index\.php\n?$/i.test(script) === false) || /\/wp-(?:content|admin|includes)\//i.test(`${script}/`));
	}
	
	/**
	 * The script of every reading of the path (readings()), then the one the server says runs where Facts have it
	 * (serverScript()): Apache's MultiViews runs /xmlrpc.php for /xmlrpc, which no reading names
	 */
	static scripts(facts) {
		const ran = typeof facts.serverScript === 'function' ? facts.serverScript() : '';
		
		return [...new Set([...Wordpress.readings(facts).map((path) => Wordpress.scriptOf(path)), ...(ran === '' ? [] : [ran])])];
	}
	
	/**
	 * Every path a server may run for a request, as the kernel's Facts' paths() reads them: path(), and where a raw `#`
	 * stands before the query, the path read with it as a character up to the first raw `?`, as LiteSpeed reads it, and
	 * Apache's, which resolves the path before it decodes it (pathResolvedFirst()). Read off the URI with what every
	 * kernel has, so an older kernel's Facts read the same way, Apache's where the kernel has it
	 */
	static readings(facts) {
		const first = typeof facts.pathResolvedFirst === 'function' ? facts.pathResolvedFirst() : '';
		
		return [...new Set([facts.path(), Facts.normalPath(facts.uri.split('?')[0]), ...(first === '' ? [] : [first])])];
	}
	
	/** a path's script as the kernel's scriptPath() cuts it: up to its first `.php` segment that a path follows, else the path */
	static scriptOf(path) {
		// PCRE's `.`, as the PHP twin reads it: any byte but a newline, a CR too
		const match = /^[^\n]*?\.php(?=\/)/i.exec(path);
		
		return match === null ? path : match[0];
	}
	
	/** whether a request addresses WordPress's batch route as the method it runs (appMethod()): the route answers POST alone */
	static isBatch(facts) {
		return facts.appMethod() === 'POST' && Wordpress.routes(facts).some((route) => route.toLowerCase() === Wordpress.BATCH_ROUTE);
	}
	
	/**
	 * A batch's `requests` where WordPress's WP_REST_Request::get_param() finds them: the JSON body when WordPress
	 * reads it as JSON, then the form, then the query — the first that sets it (isset(): null is not set), taken
	 * whatever it holds, as WordPress takes it. Null off the batch route, when none sets it, and when the JSON body
	 * that comes first went unread (batchUnread())
	 */
	static #batchList(facts) {
		// the route first: the body is read only for a batch
		if (Wordpress.isBatch(facts) === false) {
			return null;
		}
		const sources = [];
		if (Wordpress.#jsonFirst(facts)) {
			if (facts.jsonUnread) {
				return null;
			}
			sources.push(facts.json);
		}
		for (const source of [...sources, Wordpress.#flatRequests(facts.form), Wordpress.#flatRequests(facts.query)]) {
			if (source !== null && typeof source === 'object' && Object.hasOwn(source, 'requests') && source.requests !== null && source.requests !== undefined) {
				return source.requests;
			}
		}
		
		return null;
	}
	
	/**
	 * A form or a query whose `requests` a parser kept as whole keys (`requests[0][path]` one key, Express 5's
	 * default), read as PHP's parser reads those pairs for WordPress (parseStr()), a repeated name's values in the
	 * order sent; the bag as it is where it holds `requests` itself or no such key. Never the JSON body: WordPress
	 * takes its keys as they are
	 */
	static #flatRequests(bag) {
		if (bag === null || typeof bag !== 'object' || Object.hasOwn(bag, 'requests')) {
			return bag;
		}
		const pairs = [];
		for (const key in bag) {
			if (Object.hasOwn(bag, key) === false || key.startsWith('requests[') === false) {
				continue;
			}
			// a name sent twice is a list of its values, which PHP reads one pair at a time
			for (const value of Array.isArray(bag[key]) ? bag[key] : [bag[key]]) {
				pairs.push(`${encodeURIComponent(key)}=${encodeURIComponent(String(value))}`);
			}
		}
		
		return pairs.length === 0 ? bag : Wordpress.parseStr(pairs.join('&'));
	}
	
	/**
	 * Whether WordPress reads a batch's JSON body before its form: when its content type is one WordPress reads as
	 * JSON (jsonMediaType()), else whenever the adapter named no content type and handed a JSON body
	 */
	static #jsonFirst(facts) {
		const type = facts.headers['content-type'];
		
		return typeof type !== 'string' || Wordpress.jsonMediaType(type);
	}
	
	/**
	 * Whether a request is a batch whose sub-requests the kernel did not read in full: the JSON body that comes
	 * first not handed over (Facts' jsonUnread), or a list past BATCH_MAX; and whether it may be one the kernel did
	 * not see (inputCut())
	 */
	static batchUnread(facts) {
		// pairs past the ones read may name the batch route, the method it runs as or its list
		if (Wordpress.inputCut(facts)) {
			return true;
		}
		// the route first: the body is read only for a batch
		if (Wordpress.isBatch(facts) === false) {
			return false;
		}
		
		return (Wordpress.#jsonFirst(facts) && facts.jsonUnread) || Wordpress.batchOverflows(facts);
	}
	
	/**
	 * Whether WordPress may route the request by a parameter the kernel did not read: its query, or on a POST its
	 * form, names one of ROUTED_BY past the pairs read, or was cut where nothing says what lies past (Facts' queryCut,
	 * formCut), and the request may reach WP::parse_request() (frontController()): the request may then be a batch,
	 * or reach a REST handler, the kernel did not see, and every vpatch a batch may reach holds unread
	 * (batchUnread(), batchReaches()). Never a dispatch, whose route the host named
	 */
	static inputCut(facts) {
		// the router first: a form is parsed for no script that never runs it
		if (Wordpress.matched(facts) !== null || Wordpress.frontController(facts) === false) {
			return false;
		}
		
		// the query first: the form is parsed only for a POST, where PHP fills $_POST
		return Wordpress.#routedPast(facts.queryCut) || (facts.method.toUpperCase() === 'POST' && Wordpress.#routedPast(facts.formCut));
	}
	
	/**
	 * Whether a cut (Facts' queryCut, formCut) may hold a parameter of ROUTED_BY: it names one, holds another value
	 * of one that some site reads (Tail's fields()), or says nothing of what lies past
	 */
	static #routedPast(cut) {
		if (cut === true || cut === false || cut === null || typeof cut !== 'object') {
			return cut === true;
		}
		
		return Wordpress.ROUTED_BY.some((name) => Kernel.named(cut, name) || Kernel.kept(cut, name)?.length !== 0);
	}
	
	/**
	 * Whether a batch lists more requests than BATCH_MAX, which WordPress itself refuses to run: a vpatch the unread
	 * ones may reach fails closed at no honest cost, where a body the host did not hand over, whose count WordPress
	 * would accept, is refused only where Kernel.REFUSE_UNREAD names UNREAD_UNPINNED
	 */
	static batchOverflows(facts) {
		const list = Wordpress.isBatch(facts) ? Wordpress.#batchList(facts) : null;
		
		return list !== null && typeof list === 'object' && Object.keys(list).length > facts.limits().batch_max;
	}
	
	/**
	 * Whether a batch the kernel could not read may have reached a vpatch: a sub-request runs as this request's caller,
	 * so `who` must take this caller in, and the kernel judges every vpatch on every sub-request it reads, so the rule
	 * reaches unless one of its entries is met by no sub-request (#subMeets()). A rule with a `rest` condition (in a
	 * group too) names a REST handler and always reaches — the PHP twin's
	 */
	static batchReaches(rule, facts) {
		let routed = false;
		let open = true;
		for (const entry of rule.conditions ?? []) {
			let met = false;
			for (const member of Object.hasOwn(entry, GROUP_ANY) ? entry[GROUP_ANY] : [entry]) {
				routed = routed || member?.target === 'rest';
				// asked until one member is met: the rest of the group reads nothing
				met = met || Wordpress.#subMeets(member, facts);
			}
			open = open && met;
		}
		if (routed === false && open === false) {
			return false;
		}
		
		// who alone, as patched() judges it for this caller
		return Kernel.patched({who: rule.who, conditions: []}, facts) !== null;
	}
	
	/**
	 * Whether some sub-request of this batch can meet a condition (batchReaches()). Its method, route, query, body, JSON
	 * and headers are the sender's, so any condition on them can be met. A `path` is met only under the REST prefix
	 * (#pathMeets()). The cookies, the uploads and an XML-RPC call are never a sub-request's own: such a condition is
	 * judged on an empty sub-request (#batchProbe()), which reads of them what every sub-request reads
	 */
	static #subMeets(member, facts) {
		const target = String(member?.target ?? '');
		if (target === 'path') {
			return Wordpress.#pathMeets(member, facts);
		}
		if (Wordpress.BATCH_OWN_TARGETS.some((own) => target === own || target.startsWith(`${own}:`))) {
			return Kernel.condition(member, Wordpress.#batchProbe(facts)) !== null;
		}
		
		return true;
	}
	
	/**
	 * Whether a `path` condition can hold on a sub-request (#subMeets()), whose path is its route under the REST prefix:
	 * WordPress matches an item's path against its routes as sent, dot segments unresolved, so no item runs a script.
	 * `equals` and `in` need a value that is the prefix or lies below it; `prefix` one the prefix path starts with, or
	 * one below it; a `suffix` naming a `.php` file names that script, whose code no route's handler is. Any other
	 * test, and any with decode steps, a route can meet: it may end in or contain anything
	 */
	static #pathMeets(member, facts) {
		const test = String(member?.test ?? '');
		const steps = member?.decode ?? [];
		const given = member?.value;
		if (Array.isArray(steps) === false || steps.length > 0) {
			return true;
		}
		if (test === 'suffix') {
			return typeof given !== 'string' || asciiLower(given).endsWith(Wordpress.SCRIPT_SUFFIX) === false;
		}
		if (Wordpress.BATCH_PATH_TESTS.includes(test) === false) {
			return true;
		}
		// folded as the condition is read: a caseless host reads every path so (Kernel.condition())
		const ci = member.ci !== false || facts.caseless;
		const fold = (text) => (ci ? asciiLower(text) : text);
		const root = fold(`/${Wordpress.restPrefix(facts)}`);
		// `in` reads the texts of its list; `equals` and `prefix` one text, anything else as ''
		const values = test === 'in'
			? (Array.isArray(given) ? given.filter((value) => typeof value === 'string') : [])
			: [typeof given === 'string' ? given : ''];
		
		return values.some((value) => {
			const path = fold(Facts.bytes(value));
			
			return path === root
				|| path.startsWith(`${root}/`)
				|| (test === 'prefix' && `${root}/`.startsWith(path));
		});
	}
	
	/**
	 * An empty sub-request of this batch (#subMeets()): what a condition on the cookies, the uploads or an XML-RPC call
	 * reads on any sub-request, whatever the item holds. Built once per request
	 */
	static #batchProbe(facts) {
		const uri = `/${Wordpress.restPrefix(facts)}/`;
		// no route and no methods of a dispatch: a sub-request has its own
		const options = {[Wordpress.OPTION_ROUTE]: null, [Wordpress.OPTION_METHODS]: null};
		
		return facts.kept('wordpress:batchProbe', () => facts.derived('POST', uri, {}, null, null, {}, uri, options));
	}
	
	/** the route after the first `/<prefix>` followed by a slash or the end, as WordPress's rewrite reads it, with case; null for none */
	static routeIn(path, prefix) {
		const needle = `/${prefix}`;
		let at = path.indexOf(needle);
		while (at !== -1) {
			const rest = path.slice(at + needle.length);
			// `/wp-jsonx` is not the prefix: look further
			if (rest === '' || rest[0] === '/') {
				return Wordpress.untrailed(rest);
			}
			at = path.indexOf(needle, at + 1);
		}
		
		return null;
	}
	
	/** a route as WordPress's untrailingslashit() leaves it; none is the index route */
	static untrailed(route) {
		// a scan from the end: an end-anchored replace tries the anchor from every slash of an inner run
		let end = route.length;
		while (end > 0 && (route[end - 1] === '/' || route[end - 1] === '\\')) {
			end--;
		}
		const trimmed = route.slice(0, end);
		
		return trimmed === '' ? '/' : trimmed;
	}
	
	/**
	 * `shortcode:<tag>.<attribute>` as [tag, attribute]: split at the last `.`, as an attribute name holds none; the
	 * attribute lower-cased as WordPress lower-cases names — a name, a position (`0`, `1`, …) or `*` for every one.
	 * Null when the step is not one
	 */
	static shortcodeStep(step) {
		if (typeof step !== 'string' || step.startsWith('shortcode:') === false || Buffer.byteLength(step, 'utf8') > 200) {
			return null;
		}
		const rest = step.slice('shortcode:'.length);
		const at = rest.lastIndexOf('.');
		if (at < 0) {
			return null;
		}
		const tag = rest.slice(0, at);
		const attribute = asciiLower(rest.slice(at + 1));
		
		return Wordpress.SHORTCODE_TAG.test(tag) && /^(?:[a-z0-9_-]{1,100}|\*)$/.test(attribute) ? [tag, attribute] : null;
	}
	
	/** `block:<namespace/name>.<dot.path>` as [name, path], the path as the json: target walks one; null when the step is not one */
	static blockStep(step) {
		if (typeof step !== 'string' || step.startsWith('block:') === false || Buffer.byteLength(step, 'utf8') > 200) {
			return null;
		}
		const rest = step.slice('block:'.length);
		const at = rest.indexOf('.');
		const [name, path] = at < 0 ? [rest, ''] : [rest.slice(0, at), rest.slice(at + 1)];
		
		return Wordpress.BLOCK_NAME.test(name) && path !== '' ? [name, path] : null;
	}
	
	/**
	 * Every `[<tag>` in a byte string with its attributes as WordPress reads them (shortcodeAttributes()): an
	 * occurrence not followed by a word character or a hyphen, its attribute text up to the first `]` less a
	 * self-closing `/` — read in do_shortcode()'s view of the value and, where it holds markup, in the value as
	 * written too: a shortcode inside an element's attribute runs there. Every occurrence, an escaped `[[tag]]` too:
	 * a nested do_shortcode() sees only its content and may run one the whole value shows escaped. An attribute text
	 * that spans a tag WordPress rewrites first is not read in full; so is the rest past OCCURRENCES_MAX occurrences
	 * or ATTRIBUTES_MAX bytes of attribute text — the second value says so
	 *
	 * The view is the value after do_shortcodes_in_html_tags(): `&#91;` and `&#93;` written `&#091;` and `&#093;`,
	 * and the brackets inside every HTML element escaped (elementEnd()). So an occurrence inside an element is none
	 * there, and an attribute text runs on past a `]` inside one (shortcodeClose()). The view is never written out
	 * whole: the elements are walked once, in step with the occurrences, and only an attribute text is written as
	 * the view shows it (shortcodeShown()) — a value costs its length, whatever it holds, and no more memory than
	 * the texts read. `tag` is one shortcodeStep() reads
	 *
	 * @returns {[Map<string, string>[], boolean]}
	 */
	static shortcodes(value, tag) {
		const found = [];
		let cut = false;
		let budget = Wordpress.ATTRIBUTES_MAX;
		const open = `[${tag}`;
		// not in the value as written: not in the view either, which adds no bracket and no byte a tag may hold
		if (value.includes(open) === false) {
			return [found, cut];
		}
		// the two entities as the view writes them: any `&#91;` it holds is a bracket it escaped
		const text = value.replaceAll('&#91;', '&#091;').replaceAll('&#93;', '&#093;');
		// the element the walk stands in or before, [from, to): none yet, and both past the end when none is left
		let from = 0;
		let to = 0;
		for (let at = text.indexOf(open); at >= 0; at = text.indexOf(open, at + 1)) {
			while (to <= at) {
				from = text.indexOf('<', to);
				if (from < 0) {
					from = text.length;
					to = Infinity;
					
					break;
				}
				to = Wordpress.elementEnd(text, from);
			}
			const after = at + open.length;
			// inside an element the view holds no bracket; `[tagx` and `[tag-x` are other tags
			if (from < at || (after < text.length && /[A-Za-z0-9_-]/.test(text[after]))) {
				continue;
			}
			const closing = Wordpress.shortcodeClose(text, after, budget);
			// no `]` outside an element after this one: none after a later one either
			if (closing === null) {
				break;
			}
			const [close, grown, rewritten] = closing;
			budget -= close - after + grown;
			if (found.length === Wordpress.OCCURRENCES_MAX || budget < 0) {
				return [found, true];
			}
			// a tag WordPress rewrites before it reads this text: what it reads there is not known
			cut = cut || rewritten;
			const end = close > after && text[close - 1] === '/' ? close - 1 : close;
			const written = text.slice(after, end);
			found.push(Wordpress.shortcodeAttributes(grown > 0 ? Wordpress.shortcodeShown(written) : written));
		}
		if (value.includes('<') === false) {
			return [found, cut];
		}
		// the value as written: what an element's attribute holds runs there
		for (let at = value.indexOf(open); at >= 0; at = value.indexOf(open, at + 1)) {
			const after = at + open.length;
			if (after < value.length && /[A-Za-z0-9_-]/.test(value[after])) {
				continue;
			}
			const close = value.indexOf(']', after);
			if (close < 0) {
				break;
			}
			budget -= close - after;
			if (found.length === Wordpress.OCCURRENCES_MAX || budget < 0) {
				return [found, true];
			}
			const end = close > after && value[close - 1] === '/' ? close - 1 : close;
			found.push(Wordpress.shortcodeAttributes(value.slice(after, end)));
		}
		
		return [found, cut];
	}
	
	/**
	 * Where a shortcode's attribute text ends in do_shortcode()'s view of a value: the first `]` at or after `after`
	 * that no element holds. With it, the bytes the view adds before it — four for each bracket an element holds,
	 * which it writes as an entity — and whether a tag WordPress rewrites first lies before it: an element, no
	 * comment and no CDATA section, that holds both brackets, whose attributes' shortcodes run first and are filtered
	 * through kses. Null when no such `]` follows. `after` stands outside every element. Past `room` bytes of the
	 * view the two are counted no further: the text is then longer than may be read, and only its end is looked for
	 *
	 * @returns {?[number, number, boolean]}
	 */
	static shortcodeClose(text, after, room) {
		// how often a byte stands in a piece: looked for no further than the piece
		const count = (piece, byte) => {
			let times = 0;
			for (let at = piece.indexOf(byte); at >= 0; at = piece.indexOf(byte, at + 1)) {
				times++;
			}
			
			return times;
		};
		let grown = 0;
		let rewritten = false;
		let at = after;
		let close = text.indexOf(']', at);
		while (close >= 0) {
			// the next element before the bracket: looked for no further than the bracket
			const gap = text.slice(at, close).indexOf('<');
			if (gap < 0) {
				return [close, grown, rewritten];
			}
			const from = at + gap;
			const to = Wordpress.elementEnd(text, from);
			at = to;
			if (from - after + grown <= room) {
				const element = text.slice(from, to);
				const opening = count(element, '[');
				const closing = count(element, ']');
				grown += 4 * (opening + closing);
				rewritten = rewritten || (opening > 0 && closing > 0 && Wordpress.elementRemark(text, from) === false);
			}
			// the bracket is the element's: the next one after it
			close = close < to ? text.indexOf(']', to) : close;
		}
		
		return null;
	}
	
	/**
	 * A text as do_shortcode()'s view shows it: the brackets inside every element written as `&#91;` and `&#93;`.
	 * The text starts and ends outside every element
	 */
	static shortcodeShown(text) {
		let shown = '';
		let at = 0;
		for (let from = text.indexOf('<'); from >= 0; from = text.indexOf('<', at)) {
			const to = Wordpress.elementEnd(text, from);
			shown += text.slice(at, from) + text.slice(from, to).replaceAll('[', '&#91;').replaceAll(']', '&#93;');
			at = to;
		}
		
		return shown + text.slice(at);
	}
	
	/**
	 * Where the HTML element that opens at `open` ends, as wp_html_split() cuts one: a comment past its `-->`, a CDATA
	 * section past its `]]>`, anything else past its `>`, each at the value's end when unclosed
	 */
	static elementEnd(value, open) {
		const through = (end, from) => {
			const at = value.indexOf(end, from);
			
			return at < 0 ? value.length : at + end.length;
		};
		if (value.startsWith('!--', open + 1)) {
			return through('-->', open + 2);
		}
		
		return value.startsWith('![CDATA[', open + 1) ? through(']]>', open + 9) : through('>', open + 1);
	}
	
	/** whether the element that opens at `open` is a comment or a CDATA section: WordPress rewrites neither */
	static elementRemark(value, open) {
		return value.startsWith('!--', open + 1) || value.startsWith('![CDATA[', open + 1);
	}
	
	/**
	 * A shortcode's attribute text as WordPress's shortcode_parse_atts() reads it, as the PHP twin runs it: no-break
	 * and zero-width spaces as one space (not UTF-8: no attributes), the pattern's six forms, names lower-cased with a
	 * later one winning (where PHP's array keeps the first one's place) and a name empty() drops dropped, a positional
	 * value appended at PHP's next index, stripcslashes() on every value, and a value with an unclosed element blanked
	 *
	 * @returns {Map<string, string>}
	 */
	static shortcodeAttributes(text) {
		const atts = new Map();
		try {
			new TextDecoder('utf-8', {fatal: true}).decode(Buffer.from(text, 'latin1'));
		} catch {
			return atts;
		}
		const spaced = text.replace(/(?:\xC2\xA0|\xE2\x80\x8B)+/g, ' ');
		// PHP's next free index: an integer name moves it past itself
		let next = null;
		const put = (name, one) => {
			const key = Wordpress.#phpIntKey(name);
			if (key !== null) {
				next = next === null || key >= next ? key + 1n : next;
			}
			atts.set(key === null ? name : String(key), one);
		};
		const push = (one) => {
			put(String(next ?? 0n), one);
		};
		for (const m of spaced.matchAll(Wordpress.SHORTCODE_ATTRIBUTES)) {
			// PHP's empty(): '' and '0'
			const filled = (group) => group !== undefined && group !== '' && group !== '0';
			if (filled(m[1])) {
				put(asciiLower(m[1]), Wordpress.#stripcslashes(m[2]));
			} else if (filled(m[3])) {
				put(asciiLower(m[3]), Wordpress.#stripcslashes(m[4]));
			} else if (filled(m[5])) {
				put(asciiLower(m[5]), Wordpress.#stripcslashes(m[6]));
			} else if (m[7] !== undefined && m[7] !== '') {
				push(Wordpress.#stripcslashes(m[7]));
			} else if (m[8] !== undefined && m[8] !== '') {
				push(Wordpress.#stripcslashes(m[8]));
			} else if (m[9] !== undefined) {
				push(Wordpress.#stripcslashes(m[9]));
			}
		}
		for (const [name, one] of atts) {
			// a `<` no `>` closes after it
			if (one.includes('<') && one.lastIndexOf('<') > one.lastIndexOf('>')) {
				atts.set(name, '');
			}
		}
		
		return atts;
	}
	
	/** a name as PHP keys an array by it: a canonical 64-bit integer string is an integer (a BigInt here), anything else null */
	static #phpIntKey(name) {
		if (/^(?:0|-?[1-9][0-9]{0,18})$/.test(name) === false) {
			return null;
		}
		const key = BigInt(name);
		
		return key >= -(2n ** 63n) && key < 2n ** 63n ? key : null;
	}
	
	/** PHP's stripcslashes() as its C source reads: n r a t v b f and a backslash, `\x` with one or two hex digits, one to three octal digits modulo 256, any other byte itself, a trailing backslash kept */
	static #stripcslashes(text) {
		const simple = {n: '\n', r: '\r', a: '\x07', t: '\t', v: '\x0b', b: '\b', f: '\f', '\\': '\\'};
		let out = '';
		for (let i = 0; i < text.length; i++) {
			if (text[i] !== '\\' || i + 1 >= text.length) {
				out += text[i];
				continue;
			}
			i++;
			if (Object.hasOwn(simple, text[i])) {
				out += simple[text[i]];
				continue;
			}
			if (text[i] === 'x' && i + 1 < text.length && /[0-9A-Fa-f]/.test(text[i + 1])) {
				let hex = text[++i];
				if (i + 1 < text.length && /[0-9A-Fa-f]/.test(text[i + 1])) {
					hex += text[++i];
				}
				out += String.fromCharCode(Number.parseInt(hex, 16));
				continue;
			}
			let octal = '';
			while (i < text.length && octal.length < 3 && text[i] >= '0' && text[i] <= '7') {
				octal += text[i++];
			}
			if (octal !== '') {
				out += String.fromCharCode(Number.parseInt(octal, 8) & 0xff);
				i--;
				continue;
			}
			out += text[i];
		}
		
		return out;
	}
	
	/**
	 * The attributes of every `<!-- wp:<namespace/name> … -->` opener or void block in a byte string, as WordPress's
	 * block parser reads a comment: each `<!--` on its own (a superset of the tokens WordPress reads one after
	 * another), a bare `wp:x` being `core/x`, the attributes `{` up to the first `}` that whitespace, an optional `/`
	 * and `-->` follow, decoded as the PHP twin's json_decode() does; invalid JSON is none. At most OCCURRENCES_MAX of
	 * them and ATTRIBUTES_MAX bytes of attributes; past either the rest is not read, and the second value says so
	 */
	static blocks(value, name) {
		const found = [];
		let budget = Wordpress.ATTRIBUTES_MAX;
		let count = 0;
		const spaceAt = (at) => {
			let end = at;
			while (end < value.length && ' \t\n\v\f\r'.includes(value[end])) {
				end++;
			}
			
			return end - at;
		};
		// the closing braces, found once: a brace that whitespace, an optional `/` and `-->` follow
		const braces = [];
		for (let at = value.indexOf('}'); at >= 0; at = value.indexOf('}', at + 1)) {
			const space = spaceAt(at + 1);
			const after = at + 1 + space;
			if (space > 0 && value.startsWith('-->', value[after] === '/' ? after + 1 : after)) {
				braces.push(at);
			}
		}
		let brace = 0;
		for (let at = value.indexOf('<!--'); at >= 0; at = value.indexOf('<!--', at + 1)) {
			let i = at + 4;
			let space = spaceAt(i);
			// a closer (`<!-- /wp:`) carries no attributes
			if (space === 0 || value.startsWith('wp:', i + space) === false) {
				continue;
			}
			i += space + 3;
			let word = Wordpress.#blockWord(value, i);
			let read = `core/${value.slice(i, i + word)}`;
			i += word;
			if (word > 0 && value[i] === '/') {
				const second = Wordpress.#blockWord(value, i + 1);
				read = `${value.slice(i - word, i)}/${value.slice(i + 1, i + 1 + second)}`;
				i += 1 + second;
				word = second;
			}
			space = spaceAt(i);
			if (word === 0 || space === 0 || read !== name) {
				continue;
			}
			i += space;
			let attrs = null;
			if (value[i] === '{') {
				while (brace < braces.length && braces[brace] <= i) {
					brace++;
				}
				// no closing brace: not a block comment
				if (brace === braces.length) {
					continue;
				}
				attrs = value.slice(i, braces[brace] + 1);
				i = braces[brace] + 1;
				i += spaceAt(i);
			}
			if (value[i] === '/') {
				i++;
			}
			if (value.startsWith('-->', i) === false) {
				continue;
			}
			budget -= attrs === null ? 0 : attrs.length;
			if (++count > Wordpress.OCCURRENCES_MAX || budget < 0) {
				return [found, true];
			}
			const json = attrs === null ? {} : Kernel.json(attrs);
			if (json !== null) {
				found.push(json);
			}
		}
		
		return [found, false];
	}
	
	/** the length of a block name's part at an offset — `[a-z][a-z0-9_-]*` — 0 for none */
	static #blockWord(value, at) {
		return /^[a-z][a-z0-9_-]*/.exec(value.slice(at, at + 200))?.[0].length ?? 0;
	}
	
	/**
	 * The XML-RPC call a request carries, as WordPress's server reads it (xmlrpc.php, IXR_Server::serve()): on a POST
	 * to a script ending in /xmlrpc.php in any reading of the path or as the server says (scripts()), the body as sent
	 * whatever its Content-Type, trimmed, through IXR_Message's
	 * reading (ixr()) — the method it names and each one system.multicall lists (IXR_Server::multiCall(), one level: a
	 * nested multicall runs nothing), and the parameters of the call and of each listed one. Null where no call runs:
	 * another script, another method, a body IXR_Message refuses or a message that is no methodCall; false where the
	 * kernel did not read it whole (unread()): past RAW_CAP, past XMLRPC_ELEMENTS_MAX, XML its reader does not follow,
	 * or no body to read — the PHP twin's, case for case. Read once per request
	 *
	 * @returns {{methods: string[], params: any[][]}|false|null}
	 */
	static xmlrpcCall(facts) {
		return facts.kept('xmlrpc', () => {
			if (facts.outer !== null || facts.method.toUpperCase() !== 'POST'
				|| Wordpress.scripts(facts).some((script) => script.toLowerCase().endsWith(Wordpress.XMLRPC_SCRIPT)) === false) {
				return null;
			}
			const raw = facts.raw();
			// a call the kernel cannot see may be any call
			if (raw === null || raw.length > facts.limits().raw_cap) {
				return false;
			}
			const message = Wordpress.ixr(phpTrim(raw));
			if (message === null || message === false) {
				return message;
			}
			const methods = [message.method];
			const params = [message.params];
			// the calls system.multicall runs, each with its own parameters
			const calls = message.method === 'system.multicall' ? message.params[0] : null;
			for (const call of calls !== null && typeof calls === 'object' ? Object.values(calls) : []) {
				const name = call !== null && typeof call === 'object' ? call.methodName : undefined;
				if (typeof name === 'string') {
					methods.push(name);
				}
				if (call !== null && typeof call === 'object' && call.params !== null && typeof call.params === 'object') {
					params.push(call.params);
				}
			}
			
			return {methods, params};
		});
	}
	
	/**
	 * A message as IXR_Message::parse() reads it: the XML declaration taken out of the first 100 bytes and a DOCTYPE
	 * without a subset out of the first 200, a root of methodCall, methodResponse or fault, at most XMLRPC_ELEMENTS_MAX
	 * elements, then each tag as tag_open(), cdata() and tag_close() read it (#ixrClose()) over the XML (xmlEvents()).
	 * Null where IXR_Message refuses the message or it is no methodCall, false where the reader does not follow it.
	 * What IXR_Message takes off the front is read past, as the PHP twin reads it
	 *
	 * @returns {{method: string, params: any[]}|false|null}
	 */
	static ixr(text) {
		let message = text;
		let window = message.slice(0, 100);
		let head = window.replace(/<\?xml[\s\S]*?\?>/, '');
		// a declaration that begins the message leaves the rest of the window at its end: the message is read from there; one in
		// the window's middle, which no client writes, is taken out as IXR_Message takes it
		if (window.endsWith(head) === false) {
			message = phpTrim(head + message.slice(100));
			window = '';
			head = '';
		}
		let from = Wordpress.#trimmedFrom(message, window.length - head.length);
		// a DOCTYPE is taken off the next 200 bytes' start alone: read past the same way
		window = message.slice(from, from + 200);
		from = Wordpress.#trimmedFrom(message, from + window.length - window.replace(/^<!DOCTYPE[^>]*>/i, '').length);
		const span = message.slice(from, from + 20);
		const end = span.search(/[> \t\r\n]/);
		const root = span.slice(0, end === -1 ? span.length : end);
		if (from >= message.length || ['<methodCall', '<methodResponse', '<fault'].includes(root) === false) {
			return null;
		}
		// WordPress refuses more by default; the xmlrpc_element_limit filter may raise it, so the rest is unread, not refused
		let elements = 0;
		for (let at = message.indexOf('<', from); at !== -1; at = message.indexOf('<', at + 1)) {
			if (++elements > 2 * Wordpress.XMLRPC_ELEMENTS_MAX) {
				return false;
			}
		}
		const state = {contents: '', type: '', stack: [], kinds: [], names: [], params: [], method: ''};
		const read = Wordpress.xmlEvents(message, (event, data) => {
			if (event === 'text') {
				state.contents += data;
			} else if (event === 'open') {
				state.contents = '';
				if (data === 'methodCall' || data === 'methodResponse' || data === 'fault') {
					state.type = data;
				} else if (data === 'data' || data === 'struct') {
					state.kinds.push(data === 'data' ? 'array' : 'struct');
					// a struct keeps every member name as its own key, `__proto__` too
					state.stack.push(data === 'data' ? [] : Object.create(null));
				}
			} else {
				Wordpress.#ixrClose(state, data);
			}
		}, from);
		if (read === false) {
			return false;
		}
		
		return state.type === 'methodCall' ? {method: state.method, params: state.params} : null;
	}
	
	/** the first offset from `from` on that PHP's trim() would not take off */
	static #trimmedFrom(message, from) {
		let at = from;
		while (at < message.length && ' \t\n\r\0\x0B'.includes(message[at])) {
			at++;
		}
		
		return at;
	}
	
	/**
	 * IXR_Message::tag_close(): a typed value as WordPress gets it — an int as PHP's (int) reads its trimmed text
	 * (phpInt()), a double as PHP's (float) does (phpDouble()), a boolean '1' or '', a base64 decoded as
	 * base64_decode() does without strict (phpBase64()), a string trimmed, an untyped value that is not blank as sent,
	 * a date as its trimmed text — added to the struct (under the open member's name) or the array open, else to the
	 * parameters; a name pushed, a member popped, the method name trimmed; the contents emptied whatever the tag
	 */
	static #ixrClose(state, tag) {
		const contents = state.contents;
		state.contents = '';
		let value = null;
		switch (tag) {
			case 'int':
			case 'i4': value = Wordpress.phpInt(phpTrim(contents)); break;
			case 'double': value = Wordpress.phpDouble(phpTrim(contents)); break;
			case 'dateTime.iso8601':
			case 'string': value = phpTrim(contents); break;
			case 'value': value = phpTrim(contents) !== '' ? contents : null; break;
			case 'boolean': value = phpTrim(contents) === '' || phpTrim(contents) === '0' ? '' : '1'; break;
			case 'base64': value = Wordpress.phpBase64(contents); break;
			case 'data':
			case 'struct':
				value = state.stack.pop() ?? null;
				state.kinds.pop();
				break;
			case 'member': state.names.pop(); break;
			case 'name': state.names.push(phpTrim(contents)); break;
			case 'methodName': state.method = phpTrim(contents); break;
		}
		if (value === null) {
			return;
		}
		if (state.stack.length === 0) {
			state.params.push(value);
		} else if (state.kinds[state.kinds.length - 1] === 'struct') {
			// no member open: PHP reads the missing name as null, the key ''
			state.stack[state.stack.length - 1][state.names.length === 0 ? '' : state.names[state.names.length - 1]] = value;
		} else {
			state.stack[state.stack.length - 1].push(value);
		}
	}
	
	/**
	 * A document's elements as libxml2 (PHP's ext/xml, which IXR_Message parses with) hands them to a handler — `open`
	 * and `close` with the tag, `text` with the character data between two tags, one event a run, its line ends folded
	 * to one `\n` and its references decoded (the five XML ones, numeric ones of any length to UTF-8; #text()), CDATA as
	 * it is, line ends and all; comments and processing instructions skipped. A name is read as XML 1.0's and wider: an
	 * ASCII one as it allows, any byte past ASCII in it (where libxml2 refuses such a name, WordPress runs nothing).
	 * False where the document is anything else or not well formed: no UTF-8, a DOCTYPE, an unknown entity, a control
	 * byte, a tag closed out of order. The document starts at `from`, and the bytes before it are held to the same UTF-8
	 * and control-byte checks. Read once from start to end: the next `<`, `&`, `\r` and `]]>` are each looked for once,
	 * never again from every place between, and a run is written once. Over bytes, as the PHP twin's
	 */
	static xmlEvents(xml, handler, from = 0) {
		try {
			new TextDecoder('utf-8', {fatal: true}).decode(Buffer.from(xml, 'latin1'));
		} catch {
			return false;
		}
		// no control byte but tab and line ends, no U+FFFE or U+FFFF
		if (/[\x00-\x08\x0B\x0C\x0E-\x1F]|\xEF\xBF[\xBE\xBF]/.test(xml)) {
			return false;
		}
		const name = '[A-Za-z_:\\x80-\\xFF][A-Za-z0-9._:\\x80-\\xFF-]*';
		const closing = new RegExp(`<\\/(${name})[ \\t\\r\\n]*>`, 'y');
		const starting = new RegExp(`<(${name})((?:[ \\t\\r\\n]+${name}[ \\t\\r\\n]*=[ \\t\\r\\n]*(?:"[^<"]*"|'[^<']*'))*)[ \\t\\r\\n]*(\\/?)>`, 'y');
		const instruction = new RegExp(`<\\?(${name})(?:[ \\t\\r\\n]|\\?>)`, 'y');
		const open = [];
		let rooted = false;
		let at = from;
		// where the next `<`, `&`, `\r` and `]]>` stand, each looked for again only once `at` passed it
		const next = {'<': -1, '&': -1, '\r': -1, ']]>': -1};
		const nextOf = (mark) => {
			if (next[mark] < at) {
				const found = xml.indexOf(mark, at);
				next[mark] = found === -1 ? xml.length : found;
			}
			
			return next[mark];
		};
		const sticky = (pattern) => {
			pattern.lastIndex = at;
			
			return pattern.exec(xml);
		};
		while (at < xml.length) {
			const end = nextOf('<');
			if (end > at) {
				// outside the root only blanks, a reference no blank either; `]]>` is no text anywhere
				if ((open.length === 0 && /[^ \t\r\n]/.test(xml.slice(at, end))) || nextOf(']]>') < end) {
					return false;
				}
				// a run without a reference or a carriage return is handed over as it stands
				const text = open.length === 0 ? '' : (nextOf('&') >= end && nextOf('\r') >= end ? xml.slice(at, end) : Wordpress.#text(xml, at, end));
				if (text === null) {
					return false;
				}
				if (open.length > 0) {
					handler('text', text);
				}
				at = end;
				continue;
			}
			if (xml.startsWith('<!--', at)) {
				const end = xml.indexOf('-->', at + 4);
				const body = end === -1 ? '' : xml.slice(at + 4, end);
				if (end === -1 || body.includes('--') || body.endsWith('-')) {
					return false;
				}
				at = end + 3;
				continue;
			}
			if (xml.startsWith('<![CDATA[', at)) {
				const end = xml.indexOf(']]>', at + 9);
				if (open.length === 0 || end === -1) {
					return false;
				}
				// as it is, its line ends too: libxml2's push parser, which ext/xml runs, hands a CDATA section over unfolded
				handler('text', xml.slice(at + 9, end));
				at = end + 3;
				continue;
			}
			if (xml.startsWith('<?', at)) {
				const end = xml.indexOf('?>', at + 2);
				const target = sticky(instruction);
				// a declaration anywhere but the start is an error to libxml2
				if (end === -1 || target === null || asciiLower(target[1]) === 'xml') {
					return false;
				}
				at = end + 2;
				continue;
			}
			if (xml.startsWith('</', at)) {
				const tag = sticky(closing);
				if (tag === null || open.length === 0 || open.pop() !== tag[1]) {
					return false;
				}
				handler('close', tag[1]);
				at += tag[0].length;
				continue;
			}
			// a start tag: its name, attributes each after a blank and named once, `>` or `/>`
			const tag = rooted && open.length === 0 ? null : sticky(starting);
			if (tag === null || Wordpress.#xmlAttributes(tag[2], name) === false) {
				return false;
			}
			rooted = true;
			handler('open', tag[1]);
			if (tag[3] === '/') {
				handler('close', tag[1]);
			} else {
				open.push(tag[1]);
			}
			at += tag[0].length;
		}
		
		return rooted && open.length === 0;
	}
	
	/** the five XML entities, each as its name and the byte it stands for */
	static #NAMED = [['lt;', 0x3C], ['gt;', 0x3E], ['amp;', 0x26], ['quot;', 0x22], ['apos;', 0x27]];
	
	/**
	 * A text run's bytes as libxml2 hands them over: `\r\n` and a lone `\r` one `\n`, each reference the text it stands
	 * for — the five XML entities, a numeric one as UTF-8, its digits as many as sent (leading zeros included, as
	 * libxml2 reads them), at most seven decimal or six hex ones past them; null where an `&` opens none of them (a bare
	 * one, an unknown entity, `&#X41;`) or one names a code point XML allows no document (`&#0;`, a surrogate, past
	 * U+10FFFF). Written once into a buffer of the run's size: a reference is never shorter than its bytes, nor a line
	 * end, so the run fits
	 */
	static #text(xml, from, to) {
		const out = Buffer.allocUnsafe(to - from);
		let length = 0;
		for (let at = from; at < to; at++) {
			const code = xml.charCodeAt(at);
			if (code === 0x0D) {
				out[length++] = 0x0A;
				if (xml.charCodeAt(at + 1) === 0x0A) {
					at++;
				}
				continue;
			}
			if (code !== 0x26) {
				out[length++] = code;
				continue;
			}
			const named = Wordpress.#NAMED.find(([name]) => xml.startsWith(name, at + 1));
			if (named !== undefined) {
				out[length++] = named[1];
				at += named[0].length;
				continue;
			}
			if (xml.charCodeAt(at + 1) !== 0x23) {
				return null;
			}
			const hex = xml.charCodeAt(at + 2) === 0x78;
			const digits = at + (hex ? 3 : 2);
			let end = digits;
			let value = 0;
			let significant = 0;
			for (; end < to; end++) {
				const unit = xml.charCodeAt(end);
				const lower = unit | 0x20;
				const digit = unit >= 0x30 && unit <= 0x39 ? unit - 0x30 : (hex && lower >= 0x61 && lower <= 0x66 ? lower - 0x57 : -1);
				if (digit < 0) {
					break;
				}
				// leading zeros count for nothing; past seven decimal or six hex digits the code point is past U+10FFFF
				if (significant > 0 || digit > 0) {
					significant++;
					value = significant <= 7 ? value * (hex ? 16 : 10) + digit : value;
				}
			}
			const allowed = value === 0x9 || value === 0xA || value === 0xD || (value >= 0x20 && value <= 0xD7FF) || (value >= 0xE000 && value <= 0xFFFD)
				|| (value >= 0x10000 && value <= 0x10FFFF);
			if (end === digits || xml.charCodeAt(end) !== 0x3B || significant > (hex ? 6 : 7) || allowed === false) {
				return null;
			}
			// the code point as UTF-8
			if (value < 0x80) {
				out[length++] = value;
			} else if (value < 0x800) {
				out[length++] = 0xC0 | value >> 6;
				out[length++] = 0x80 | value & 0x3F;
			} else if (value < 0x10000) {
				out[length++] = 0xE0 | value >> 12;
				out[length++] = 0x80 | value >> 6 & 0x3F;
				out[length++] = 0x80 | value & 0x3F;
			} else {
				out[length++] = 0xF0 | value >> 18;
				out[length++] = 0x80 | value >> 12 & 0x3F;
				out[length++] = 0x80 | value >> 6 & 0x3F;
				out[length++] = 0x80 | value & 0x3F;
			}
			at = end;
		}
		
		return out.toString('latin1', 0, length);
	}
	
	/** whether a start tag's attributes are each named once and hold only references libxml2 reads */
	static #xmlAttributes(attributes, name) {
		const names = new Set();
		for (const pair of attributes.matchAll(new RegExp(`(${name})[ \\t\\r\\n]*=[ \\t\\r\\n]*(?:"([^"]*)"|'([^']*)')`, 'g'))) {
			const value = (pair[2] ?? '') + (pair[3] ?? '');
			if (names.has(pair[1]) || /&(?!(?:lt|gt|amp|quot|apos|#[0-9]+|#x[0-9a-fA-F]+);)/.test(value)) {
				return false;
			}
			names.add(pair[1]);
		}
		
		return true;
	}
	
	/**
	 * A text as PHP's (int) reads it, as a decimal string: leading blanks, a sign, digits with a fraction or an
	 * exponent, the rest ignored; an integer past 64 bits, or a float, saturated at the bounds, an infinite one 0
	 */
	static phpInt(text) {
		const found = /^[ \t\n\r\v\f]*([+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)/.exec(text);
		if (found === null) {
			return '0';
		}
		const number = found[1];
		const max = 9223372036854775807n;
		const min = -9223372036854775808n;
		if (/^[+-]?[0-9]+$/.test(number)) {
			const whole = BigInt(number.replace(/^\+/, ''));
			
			return (whole > max ? max : (whole < min ? min : whole)).toString();
		}
		const value = Number(number);
		if (Number.isFinite(value) === false) {
			return '0';
		}
		if (value >= 2 ** 63 || value < -(2 ** 63)) {
			return (value > 0 ? max : min).toString();
		}
		
		return BigInt(Math.trunc(value)).toString();
	}
	
	/**
	 * A double's text as the value a test reads: what PHP's (float) makes of it, as IXR_Message does — `1e3` is 1000,
	 * `500abc` 500 — in the fewest digits that read back as that double, as String() writes a number: the PHP twin's
	 * doubleOf(), byte for byte; an infinite one INF or -INF
	 */
	static phpDouble(text) {
		const found = /^[ \t\n\r\v\f]*([+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)/.exec(text);
		const value = found === null ? 0 : Number(found[1]);
		
		return Number.isFinite(value) ? String(value) : (value > 0 ? 'INF' : '-INF');
	}
	
	/**
	 * A call's parameters at a dot path, as Kernel.pickJson() walks a JSON body — `*` for any key or element, a node
	 * reached giving every leaf, depth first in the order the call holds them — with each leaf the bytes the call
	 * carried: a base64 parameter's are no text, so no leaf is encoded again as a parsed JSON string is. The leaves are
	 * walked without recursion: a call nests 30000 arrays deep at most, past any call stack
	 */
	static paramsAt(params, path) {
		let nodes = [params];
		for (const segment of path.split('.')) {
			const next = [];
			for (const node of nodes) {
				if (node === null || typeof node !== 'object') {
					continue;
				}
				if (segment === '' || segment.endsWith('*')) {
					const prefix = segment.replace(/\*+$/, '');
					next.push(...Object.entries(node).filter(([key]) => key.startsWith(prefix)).map(([, child]) => child));
				} else if (Object.hasOwn(node, segment) && (Array.isArray(node) === false || segment !== 'length')) {
					// a list's length is no key of it, as it is none of PHP's array
					next.push(node[segment]);
				}
			}
			nodes = next;
		}
		const leaves = [];
		const stack = [...nodes].reverse();
		while (stack.length > 0) {
			const node = stack.pop();
			if (node !== null && typeof node === 'object') {
				const children = Object.values(node);
				for (let at = children.length - 1; at >= 0; at--) {
					stack.push(children[at]);
				}
			} else {
				leaves.push(String(node));
			}
		}
		
		return leaves;
	}
	
	/**
	 * a text as PHP's base64_decode() reads it without strict: every byte off the alphabet skipped, `=` too, a last lone
	 * byte dropped — the alphabet's bytes gathered in one pass into a buffer, never a string for every run between two
	 * skipped bytes
	 */
	static phpBase64(text) {
		const clean = Buffer.allocUnsafe(text.length);
		let length = 0;
		for (let at = 0; at < text.length; at++) {
			const code = text.charCodeAt(at);
			if ((code >= 0x41 && code <= 0x5A) || (code >= 0x61 && code <= 0x7A) || (code >= 0x30 && code <= 0x39) || code === 0x2B || code === 0x2F) {
				clean[length++] = code;
			}
		}
		
		return Buffer.from(clean.toString('latin1', 0, length - (length % 4 === 1 ? 1 : 0)), 'base64').toString('latin1');
	}
}

/** the module as a kernel and Facts take it: `platforms: [wordpress]` */
export const wordpress = new Wordpress();
