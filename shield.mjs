/**
 * ovos/codesafe Shield kernel for Node — zero dependencies, vendor this file
 * beside codesafe-client.mjs. The PHP twin is client-php/Shield.php; the two
 * judge the same rules the same way (the conformance corpus in
 * project/application/tests/fixtures/shield-dialect.json runs through both).
 * Needs Node 16.9 or newer (Object.hasOwn()): Node 15 loads the file and it judges nothing there, Node 14 does not
 * read its syntax. Its own pull goes by fetch(), which Node has from 18: on an older Node the host hands over `http`.
 * The question of a hold needs no fetch().
 *
 *   import {Kernel, Store, Consent, koaShield} from './shield.mjs';
 *   import {wordpress} from './shield-wordpress.mjs';  // a host in front of WordPress only
 *   import * as codesafeClient from './codesafe-client.mjs';
 *
 *   const kernel = new Kernel({
 *       url: 'https://codesafe.example',
 *       key: process.env.CODESAFE_KEY,                 // the project api_key the sender holds (secret!)
 *       store: new Store('/var/cache/app/shield.json'),
 *       report: (kind, message, extra) => codesafeClient.reportRefusal(kind, message, extra),
 *       platforms: [wordpress],                        // the platform modules loaded; none on a host that is no WordPress
 *   });
 *   const consent = () => new Consent({detect: true, enforce: false});
 *   codesafeClient.init({..., rollups: true, rollupExtra: (minute) => kernel.hits(minute)});
 *   app.use(koaShield(kernel, {consent,               // before the routes, after the session or token middleware
 *       ip: (ctx) => codesafeClient.clientAddress(ctx.req),     // behind a proxy: never ctx.ip
 *       authed: (ctx) => Boolean(ctx.state.user)}));   // who is signed in; without it the threat addresses only count
 *   kernel.schedule(consent);                          // the pull, every minute (it skips inside its interval) — after
 *                                                      // the middleware, which tells the kernel whether authed was given
 *
 * The kernel knows Facts (what the adapter says about the request), Consent
 * (three switches read from the host's config on every request: detect =
 * observe, enforce = block on the rules set to block, kill = nothing and no
 * network) and
 * the Store (the ruleset in memory and in a JSON file, written temp + rename;
 * counters and hits in memory — PER PROCESS: a pm2 cluster of eight counts a
 * rate rule's limit eight times, stated on the rule like PHP's per-pool
 * APCu). It pulls (a conditional GET of the project's live rules, every
 * INTERVAL seconds, a 304 costs nothing, a failure leaves the cache alone),
 * judges (sync, over the cached ruleset: pass | observe | block, never a
 * response) and reports (through the host's sender as shield_observe /
 * shield_block / shield_rate, `matched` capped at 200 bytes, the request's
 * method, uri, host, ua and ip in the context keys the sender hoists; at most
 * Kernel.REPORTS_MAX of one request). The middlewares below hold a request's
 * reports until its response is done and then hand them over together, each
 * with the status the site answered and one trace id for the request, as
 * php-library's sender does at its shutdown flush; a direct handle() reports
 * at once. `matched`
 * and the line's path are the request's own text: the sender scrubs their
 * secrets (codesafe-client's reportRefusal does, as PHP's sender does for
 * Shield.php).
 *
 * Fails open on everything: no ruleset, an unknown contract, a rule the
 * engine cannot run, a thrown anything — the request passes. Past CEILING
 * (24 h since the last good fetch: codesafe gone silent, or the site kept from
 * it) the kernel keeps its blocking rules, each until its own expires_at, and
 * lets the rest lapse — what only observes, and the threat section; it keeps
 * judging, a failed pull holding the next off for RETRY, until one renews the
 * ruleset. The door's own 401 is codesafe refusing the key (rotated, its
 * project switched off or deleted), not a site cut off: every rule lifts at
 * once. `block` needs a PROVEN rule AND consent.enforce.
 *
 * One grammar for every runtime (dialect re2-2026, contract 1): {field:
 * uri|ua|ip|body, op: equals|prefix|contains|cidr|regex, value, ci}. PHP
 * matches BYTES, so this kernel does too: every subject is held as a byte
 * string (one char per byte, latin1), the URI decoded once byte by byte like
 * rawurldecode (never decodeURIComponent — it throws on a stray %, and yields
 * UTF-16 where PHP yields bytes), an encoded `?` or `#` in its path kept as
 * `%3F` or `%23` (Facts.decodeUri()). Literal ops fold ASCII only; regex runs
 * without `u`, `m` or `s`, so `$` is end-of-subject, `.` is one byte and
 * \w \d are ASCII, as in PCRE. Known divergence the corpus names: `\s`
 * matches byte 0xA0 here and not in PCRE.
 *
 * Two kinds: a match rule (no `kind`) decides on its own — observe or 403;
 * a rate rule (`kind: rate`, `rate: {key: ip|user|route, limit, window}`)
 * counts the requests its predicate matches — past the limit it observes or
 * answers 429 with Retry-After. Match rules are judged first: one that blocks
 * ends judgement, one that observes does not, and a rate rule counts every
 * request no rule refused or held (Kernel.judge()). The pull names
 * `X-Shield-Kinds: match,rate,threat,vpatch,mode-block,observe-all`; the door serves each
 * kind only to a kernel that names it, and says a blocking rule `block` only
 * to one naming `mode-block` — an older codesafe says `proven`, and this
 * kernel reads both (Ruleset.blocks()); `observe-all` says a match that only
 * observes never ends judgement here. A host adapter adds `caller` or
 * `caller-unknown` (Kernel.callerTold()): whether it tells who is signed in;
 * a kernel whose host cannot is served the threat section to observe. One
 * built with `later` and no `authed` adds `caller-later`: it tells at a
 * request's second look alone, and with `credential` it says at the first
 * which requests carry nothing a caller could be signed in by. The pull
 * names that as well: `credential` behind `caller-later` where the option
 * was given, `credential-unknown` where it was not.
 *
 * A match rule on one address (Ruleset.isAddress()) is counted apart: a
 * kernel keeps ADDRESS_RULES_MAX of them beside its RULES_MAX match and rate
 * rules and names `address-rules`, so the door sends it that many.
 *
 * Virtual patches, as in PHP (kind `vpatch`): `{who, conditions: [{target,
 * decode, test, value, ci}]}`, every condition holding over the request as
 * the framework parsed it — Facts' query, form, json, cookies, headers and
 * file names, an upload's bytes read whole within FILE_BUDGET through the
 * host's `fileReader` (the middlewares below read the framework's own) —
 * `who` anyone, anonymous or lacks:<capability>; what the host's `can`,
 * `nonce` and `fileReader` callbacks (sync) cannot answer, and what the
 * kernel did not read whole where Kernel.REFUSE_UNREAD does not name the
 * place — a pattern kept at the floor alone, past what the floor read, on
 * a handler no other entry pins — only observe; on the handler the rule's
 * other entries pin, and where REFUSE_UNREAD names the place — a JSON body
 * the host did not hand over (Facts' jsonUnread), a decode step's values
 * past DECODED_BUDGET, a WordPress batch whose body it could not read, an
 * upload past what FILE_BUDGET lets its test read, on a handler nothing
 * pins — it is taken to carry what the condition looks for
 * and the verdict says `unread`, as in PHP (Kernel.patched()). What the
 * kernel could not read of a JSON body it read itself, the adapter having
 * handed no document (Facts' jsonOwn), is refused so where REFUSE_UNREAD
 * names UNREAD_OWN beside the place's own bits, as the PHP twin refuses
 * php://input. A WordPress batch whose requests the kernel did not all
 * read (more than it reads, or a body past the cap) is taken to reach
 * every vpatch one of its requests could meet (Wordpress.batchReaches()),
 * for the caller `who` names: WordPress refuses one past its own count
 * regardless.
 * Every vpatch a request reaches is counted per minute beside the hits —
 * `entry`, `match`, `authed`, `spared` and `unread` (Kernel.tallied()) — and every
 * request the counting ran on is an `entry` of rule 0 (Kernel.HEARTBEAT),
 * whose `spared` is its `entry` (Store's takeHits()), as in PHP.
 *
 * Threat addresses, as in PHP: a `threats` section `{mode, pass,
 * pass_exact, addresses, ids}` for a kernel naming `threat`, judged before every
 * rule — a listed address not signed in and not on its way to sign in (the
 * script it runs ends in a `pass` path — and so does the script the server
 * says it runs, where Facts were given one, for a `pass` naming a `.php` —
 * or its whole path, as mapped and as sent, is a `pass_exact` one or lies
 * below a `pass_exact` folder, written `/folder/*` (Kernel's covers()), no
 * PATH_INFO follows the script, no raw `#` stands in the path, and no
 * platform module routes it to a
 * handler of its own) is blocked under enforce when the mode blocks, else
 * observed;
 * counted under rule 0, never reported.
 *
 * Platform modules, as in PHP (isPlatform()): what one platform's app makes of
 * a request — WordPress's REST routes and batches, its shortcode and block
 * attributes, the JSON types it reads — lives in a module of its own
 * (shield-wordpress.mjs, vendored beside this file), which the host hands the
 * Kernel (`platforms`); the middlewares below hand Facts the kernel's, and
 * their `options` (what a module reads of the host: a REST prefix). A kernel
 * drops a rule naming a module's words it was not given at the pull, as it
 * drops a kind it does not know, and Facts read none of them: nothing is
 * guessed. It reads every request with at least the modules it pulled for,
 * whatever its Facts name, and logs an entry of `platforms` that is no module.
 * The pull names the modules in X-Shield-Platforms, `core` always first. A
 * vpatch naming a handler whose method its app decides — by a module's frame
 * target or by the URL that reaches it (Kernel.namesHandler()) — reads that
 * method in `method`, where any other vpatch reads the method sent too;
 * routed() judges the vpatches on a module's frame target (Ruleset.framed())
 * again at a handler the host's app matched (the PHP twin's, which the
 * WordPress plugin calls at each REST dispatch; no middleware below has one),
 * their evidence counted once beside judge()'s (tally()).
 *
 * Fast pickup, as in PHP: the door says the project's ruleset version
 * (X-Shield-Version) on every 200 and 304 and the kernel stores it; the
 * ingest answers carry it as `shield`, and nudge() forces the next pull
 * when it differs.
 */

import {
	closeSync, constants, fstatSync, linkSync, lstatSync, openSync, readFileSync, readSync, renameSync, unlinkSync,
	writeSync,
} from 'node:fs';
import {AsyncLocalStorage} from 'node:async_hooks';
import {createHash, createHmac, randomBytes, timingSafeEqual} from 'node:crypto';
import diagnostics from 'node:diagnostics_channel';
import {connect as connectClear, isIP, isIPv4, isIPv6} from 'node:net';
import {hostname} from 'node:os';
import {connect as connectTls} from 'node:tls';
import {createContext, runInContext} from 'node:vm';

export const CONTRACT = 1;
export const DIALECT = 're2-2026';

export const FIELDS = ['uri', 'ua', 'ip', 'body'];
export const OPS = ['equals', 'prefix', 'contains', 'cidr', 'regex'];
export const MODE_OBSERVE = 'observe';
// the blocking mode, served to a kernel that names KIND_MODE_BLOCK
export const MODE_BLOCK = 'block';
// the blocking mode as a codesafe before rule modes says it — read as MODE_BLOCK
export const MODE_PROVEN = 'proven';
// named in X-Shield-Kinds: this kernel reads MODE_BLOCK — never a rule's kind
export const KIND_MODE_BLOCK = 'mode-block';
// named in X-Shield-Kinds: a match that only observes never ends this kernel's judgement — never a rule's kind
export const KIND_OBSERVE_ALL = 'observe-all';
export const VALUE_MAX = 600;
export const KINDS = ['match', 'rate', 'vpatch'];
export const RATE_KEYS = ['ip', 'user', 'route'];
export const RATE_LIMIT_MAX = 1000000;
export const RATE_WINDOW_MAX = 3600;

/** a vpatch's vocabulary — the PHP twin's Ruleset constants */
export const KIND_VPATCH = 'vpatch';
/** a vpatch's frame targets, without a name — a platform module names its own (targets()) — and the prefixes that take one (`query:file`) */
export const TARGETS = ['method', 'path'];
export const TARGET_PREFIXES = ['query', 'body', 'request', 'json', 'cookie', 'header', 'file', 'file-content', 'query-keys', 'body-keys'];
/**
 * the target that reads every value of a JSON body, at any depth, as `json:*` does, JSON_VALUES_READ of them at most
 * — and reads only what the kernel holds: a body it did not read whole gives it nothing and leaves no condition
 * unanswered, so a rule that blocks by it never refuses a body for its size
 */
export const TARGET_JSON_VALUES = 'json-values';
/** the values of one body the json-values target reads at most, in the document's order */
export const JSON_VALUES_READ = 4096;
/** the decode steps; `json:<dot.path>` is json walked to a path, as the json: target walks a body; a platform module decodes its own (decodes()) */
export const DECODES = ['url', 'base64', 'json'];
/**
 * the values one condition's decode steps yield that are built at most; the request's budget for every condition
 * together is DECODED_BUDGET, twice this: a literal test costs about a microsecond per value whatever its bytes,
 * a host's filter 2 to 33 µs, so the counts bound the CPU, and the largest page-builder save yields a fraction of
 * them; past them the condition holds as an unread JSON body does (Kernel.patched())
 */
export const DECODED_MAX = 65536;
/**
 * the decoded values a request's conditions test at most, every condition of every rule together, judge and tally
 * alike (Kernel.condition()): a literal test costs about a microsecond per value whatever its bytes, so the budget
 * bounds a request at under 200 ms whatever the rule count (half of it measured at 50 ms for `contains`, 68 ms a
 * regex, 88 ms `has_markup`), and a 30000-leaf page-builder save passes four blocking decode-bearing vpatches at one
 * handler; past it a decode-bearing condition is cut (Kernel.patched())
 */
export const DECODED_BUDGET = 131072;
/**
 * the bytes of a decode step's values a literal test reads at once, joined by NUL (Kernel's #joinedRead()), that cost
 * the budget what one value read alone does — the PHP twin's Facts::JOINED_BYTES
 */
export const JOINED_BYTES = 1024;
/** what a value the host's filter judges (unsafe_html) costs the budget: wp_kses_post() takes 2 to 33 µs where a literal test takes one */
export const HOST_TEST_WEIGHT = 32;
/**
 * the work a request's conditions do at most, every condition of every rule together, judge and tally alike (Facts'
 * spendWork()): a condition handed its values costs one, each value one more for every rule that reads it, a test
 * other than a regex's one more for every WORK_BYTES of a value it reads (Kernel's #conditionNow()), and each
 * sub-request built WORK_SUB (Kernel.subRequests()). Past it the conditions left hold unread as a cut does and the
 * report says `work` (Verdict.TAG_WORK) — the PHP twin's Facts::WORK_BUDGET.
 * Above the largest honest request measured (4,560,501); a unit takes about 2.2 µs on PHP, 1.1 µs on Node
 */
export const WORK_BUDGET = 4718592;
/** the bytes of a value a test other than a regex's reads that cost the work count one more (WORK_BUDGET) */
export const WORK_BYTES = 4096;
/** what a sub-request built costs the work count beside its conditions (WORK_BUDGET), as every rule judges it */
export const WORK_SUB = 32;
/**
 * the fewest values whose work sum is kept for the request (Kernel's #workOf()): fewer are summed where they are
 * asked, for less than a kept sum's key and keep cost here (about 280 ns a keep, 1.5 ns a value) — the PHP twin's
 * Facts::WORK_KEPT_MIN, where a value costs about 50 ns, is 4
 */
export const WORK_KEPT_MIN = 128;
/**
 * what the count of a spared request may decode of its own over the request, in what the steps read (Facts'
 * spendSpared()): judging decoded no more of a field than the conditions it reached, and the count reads what that kept
 * for free (Kernel's #decodedCounted()). A raw value past it is never decoded for the count, and what the count decodes
 * on a request costs about 0.25 ms at most, in either twin: a WordPress shortcode step over 1 KB of markup — the PHP
 * twin's Facts::SPARED_DECODE_BUDGET
 */
export const SPARED_DECODE_BUDGET = 1024;
/** what each value a step reads costs SPARED_DECODE_BUDGET beside its bytes: the JSON step takes up to about 11 µs to refuse one */
export const SPARED_STEP_COST = 64;
/** the bytes of a JSON body the PHP twin decodes at most (its Facts::JSON_CAP), and a json decode step of one value */
export const JSON_CAP = 4194304;
/** the bytes of a JSON text parsed whatever its count of values, as 1.0.3 parsed it — the PHP twin's Facts::JSON_UNCOUNTED_MAX */
export const JSON_UNCOUNTED_MAX = 1048576;
/**
 * the `[`, `{` and `,` a JSON text past JSON_UNCOUNTED_MAX holds at most to be parsed, counted before parsing
 * (Facts.jsonTooLarge()): past it the text is unread as one past JSON_CAP — the PHP twin's Facts::JSON_VALUES_MAX
 */
export const JSON_VALUES_MAX = 131072;
/** how deep JSON may nest, as the PHP twin's json_decode() counts it (512 holds containers 511 deep): its default, what an app decodes */
export const JSON_DEPTH = 512;
export const TESTS = ['equals', 'in', 'not_in', 'prefix', 'suffix', 'contains', 'regex', 'not_prefix', 'not_suffix', 'not_contains',
	'not_regex', 'numeric', 'not_numeric', 'exists', 'longer_than', 'greater_than', 'less_than', 'offsite', 'has_quote', 'has_markup',
	'unsafe_html', 'nonce_invalid', 'inside', 'cloud_metadata'];
export const LIST_TESTS = ['in', 'not_in'];
export const BARE_TESTS = ['numeric', 'not_numeric', 'exists', 'offsite', 'has_quote', 'has_markup', 'unsafe_html', 'inside', 'cloud_metadata'];
/** the tests the host answers: unanswered they only observe, and never sit in a group, where one branch would answer for the others */
export const HOST_TESTS = ['nonce_invalid', 'unsafe_html'];
/** the tests a condition names the handler a request reaches with, not what an exploit carries (Ruleset.selects()) */
export const ENTRY_TESTS = ['equals', 'in', 'prefix', 'suffix'];
/** the integer the number tests compare against at most, either way — fifteen digits, which every runtime holds exactly */
export const NUMBER_MAX = 999999999999999;
/** the schemes whose slashes a browser reads loosely and whose authority names a host (`offsite`) */
export const SPECIAL_SCHEMES = ['http', 'https', 'ftp', 'ws', 'wss'];
export const CONDITIONS_MAX = 6;
export const LIST_MAX = 50;
/** the decode steps one condition chains at most */
export const DECODE_STEPS_MAX = 2;
/** an entry `{"any": [...]}` holds when one of its GROUP_MIN to GROUP_MAX plain conditions does; it counts as one */
export const GROUP_ANY = 'any';
export const GROUP_MIN = 2;
export const GROUP_MAX = 4;
export const WHO_ANYONE = 'anyone';
export const WHO_ANONYMOUS = 'anonymous';
export const WHO_LACKS = 'lacks:';

/** the largest length a `longer_than` test takes; a body rule reads the body up to RAW_CAP */
export const BODY_CAP = 65536;

/**
 * the upload bytes a request holds, every condition of every rule together, judge and tally alike (Kernel.contents()):
 * an upload is read whole, once, by the first test that can afford it, and charged once at its size times the heaviest
 * weight a test read it with (FILE_WEIGHTS); what the tests scan of it in all is FILE_READS_BUDGET's; past either a
 * condition is cut (Kernel.patched()) — the PHP twin's
 */
export const FILE_BUDGET = 16777216;
/**
 * the weighted upload bytes a request's file-content tests scan in all: each test its upload's size times its weight,
 * in full however many tests read that upload before it (Facts.spendFile()), as each scans it again. Four times
 * FILE_BUDGET, so the dozen tests a ruleset may hold over an upload of a few MiB are all read; a request reads its
 * uploads for up to about 300 ms then whatever the rule count; past it a condition is cut (Kernel.patched()) —
 * the PHP twin's
 */
export const FILE_READS_BUDGET = 4 * FILE_BUDGET;
/** the least one test over one upload spends, as opening a small file costs more than its bytes: a request reads 256 small uploads at most */
export const FILE_TEST_MIN = 65536;
/**
 * what a test over an upload's bytes weighs against a literal one: the markup test 4, the URL test (offsite) 2 and the
 * host's HTML filter (wp_kses_post(), up to 6 s a MiB) 512, as in the PHP twin — offsite runs here at most 7 ms a MiB
 * (a host's trailing dots), so 8 MiB of it alone takes 50 ms and 16 MiB 110 ms, and the two tests for an inside
 * address read a value as it does; a regex 2048 times its cost over
 * RegexGate.RUN_COST_MAX
 * (Kernel.#weighted()), as V8 backtracks the shapes the gate admits quadratically (`a[^=]*=b` over a run of `a`: 300 ms
 * over 16 KiB, 4.6 s over 64 KiB), so a pattern with `+` reads 8 KiB of a request's uploads, whole, and one of counts
 * alone further (`\w{0,200}x` weighs 402, 41 KiB) — one without a quantifier (RegexGate.width()) 1, as V8 runs it in a
 * line (a 600-byte one at most 4.4 ms a MiB); every other test weighs 1
 */
export const FILE_WEIGHTS = {has_markup: 4, offsite: 2, unsafe_html: 512, regex: 2048, not_regex: 2048, inside: 2, cloud_metadata: 2};
/** a value at least this long that a literal test folds is folded in one pass over its bytes, never a call per run of capitals */
const FOLD_PASS_MIN = 1024;
/** the bytes a run's search (RegexGate.literals()) folds at a time, so it stops near where the run is found */
const LITERAL_CHUNK = 65536;

/**
 * A REGEX rule reads at most this many bytes of a longer subject it may not
 * read whole (the literal ops read all of it). V8's RegExp has no
 * backtracking limit, unlike PCRE's pcre.backtrack_limit. The dialect's gate
 * (RegexGate, which codesafe runs too: no repeated alternation, at most two
 * unbounded quantifiers, none that can match the same byte back to back)
 * bounds what a rule can ask, but a pattern it misreads, or an engine that
 * differs from its model, could run an unanchored exec in cubic time:
 * `\w+\w+=` takes seconds on a few KiB of hostile input. The cap is the
 * second wall behind the gate. 1 KiB reads the whole URI or user agent of
 * any ordinary request, and a body's first KiB, where a payload's tell sits.
 * Every value of this many bytes or fewer is read whole, whatever the
 * request spent. A longer subject is read whole where it may be: a lean
 * pattern (RegexGate.lean()) and one without a quantifier
 * (RegexGate.width()) within REGEX_LEAN_BUDGET; V8's linear engine, where
 * the host runs it (LINEAR_ENGINE), within REGEX_LINEAR_BUDGET; any other
 * pattern over a subject of REGEX_WHOLE_MAX weighted bytes at most, within
 * REGEX_WHOLE_BUDGET, and of REGEX_WHOLE_BYTES whatever its cost. Past the
 * cut a condition that matched nothing is unread, never "no match", as the
 * PHP twin holds what it did not read whole: a blocking vpatch refuses it
 * at the handler it pins and where nothing pins one (Kernel.UNREAD_UNPINNED
 * in REFUSE_UNREAD), and a blocking match rule refuses it unread too
 * (Kernel.UNREAD_MATCH, Kernel's #decide()).
 */
export const REGEX_SUBJECT_CAP = 1024;

/**
 * the longest string V8 hashes by its characters (String::kMaxHashCalcLength): a longer one hashes by its length
 * alone, so a map keyed by many such strings of one length compares each new one with every one it holds
 */
export const HASHED_MAX = 16383;

/**
 * the longest subject a quantified regex reads whole without the linear
 * engine, its bytes weighted by the pattern's cost (Kernel.#weighted()):
 * V8 runs `\w+x` over 8 KiB in 45 ms, `\w{1,4}\w+x` (four times the
 * weight) over 2 KiB in 11 ms, quadratic past it; a pattern of counts alone
 * reads further, as V8 runs it in a line (`[^\s<>"'?#]{0,200}\.[a-z_-]{1,8}`,
 * cost 804: 10 KiB). So an honest value of a few KiB is read, never refused
 * unread on the handler a vpatch pins
 */
export const REGEX_WHOLE_MAX = 8192;

/**
 * the most bytes a quantified regex reads whole without the linear engine,
 * whatever its cost: the cost is a model, and this bounds what its error can
 * cost. It meets REGEX_WHOLE_MAX at a cost of 128, where the slowest shapes
 * measured (`\w{0,127}x`, eight `\w{15}` branches) take V8 38 ms over it; a
 * pattern at the gate's ceiling would take 235 ms
 */
export const REGEX_WHOLE_BYTES = 65536;

/** the weighted bytes a request's quantified regexes read whole past REGEX_SUBJECT_CAP without the linear engine, every condition and match rule together: 180 ms at most */
export const REGEX_WHOLE_BUDGET = 32768;

/**
 * the bytes V8's linear engine reads a request at the floor (Kernel's #regexFind()), every condition and match rule
 * together. Over the gate's admitted patterns at their worst pump it takes 440 ms a MiB for `:\bT$`, 820 ms for
 * `\w{0,16}\t`, and 430 ms to 1.1 s on a loaded host for `@{0,15}[a-f0-9]\d\s+[a-f0-9]?` and
 * `[\d-][a-]{0,16}\x41+?,`: a request's MiB of the slowest is that long, and no read above the floor runs after it
 * (REGEX_WORK_MAX)
 */
export const REGEX_LINEAR_BUDGET = 1048576;

/**
 * the work a request's regex reads do at most, every budget together (Facts.spendRegex(), spendLean()), in lean
 * weighted bytes (LEAN_BASE, about 8 ns each): a read whole without the linear engine counts its weighted bytes
 * WHOLE_WORK times, one through the linear engine its bytes by the pattern's cost (LINEAR_WORK_BASE,
 * LINEAR_WORK_ONCE), a lean read and a scan what they weigh. A read of the floor counts and is never refused; one
 * above the floor is refused past it and falls back to the floor (Kernel.#regexFind()). Measured on one request
 * that asks every budget for the shape it likes least: 207 ms without the linear engine (four whole reads of 4 KiB,
 * sixteen of a KiB and a lean read of 18 KiB at cost 1024); with it, the floor's linear MiB (REGEX_LINEAR_BUDGET)
 * and the first KiB of each other rule, about 600 ms on that host. The reads by words' starts spend a pool of their
 * own outside it (WORDS_BUDGET), up to about 150 ms more, the reads by two words' places one beside it
 * (GAP_BUDGET), up to about 37 ms more, and the reads of an upload past what its test's weight reads a third
 * (UPLOAD_READ_BUDGET), up to about 37 ms more
 */
export const REGEX_WORK_MAX = 37748736;

/** what a weighted byte of a whole read without the linear engine (Kernel.#weighted()) counts against REGEX_WORK_MAX */
export const WHOLE_WORK = 640;

/**
 * what a byte V8's linear engine reads counts against REGEX_WORK_MAX, beside LINEAR_WORK_ONCE for each unit of the
 * pattern's cost read once: V8's linear engine takes 440 ms a MiB for `:\bT$` (once 1: 53 here, about 420 ns a
 * byte) and 820 ms for `\w{0,16}\t` (17: 133), the slowest measured over the gate's admitted patterns
 */
export const LINEAR_WORK_BASE = 48;

/** what each unit of a pattern's cost with its unbounded quantifiers read once (RegexGate.cost()) adds to a linear byte's work */
export const LINEAR_WORK_ONCE = 5;

/**
 * what a byte weighs beside a lean pattern's cost (Kernel.leanWeighted()): its cost is RegexGate.cost() with every
 * unbounded quantifier read once. Measured over the gate's corpus at 64 KiB, a weighted MiB takes V8 8.2 ms at
 * worst: `\w{15}!|\w{15}#|…` (cost 960) 7.9 s a MiB, `\s{1,8}on[a-z]{3,15}=` (35) 32 ms, `<\?php\s+\w+` (1) 4 ms
 */
export const LEAN_BASE = 1;

/**
 * the weighted bytes (LEAN_BASE) a request's lean quantified regexes (RegexGate.lean()) read whole, every condition
 * and match rule together, every read charged in full (Facts.spendLean()): 36 weighted MiB, about 150 ms at
 * worst — 9 MiB under two patterns of cost 1, 36 KiB at the gate's ceiling, and patterns without a quantifier within
 * it too (Kernel.widthWeighted()). Past it a value is read
 * to its floor (Kernel's #regexFind()), and what the floor leaves unread a blocking vpatch refuses on the handler it
 * pins, a blocking vpatch or match rule where REFUSE_UNREAD names the place (#decide()) — the PHP twin's
 * REGEX_LINEAR_BUDGET_INTERPRETED
 */
export const REGEX_LEAN_BUDGET = 37748736;

/**
 * what the reads a start at a time around the places a lean pattern's words stand (Kernel's #wordsRead()) may
 * spend, a pool of their own of 18 weighted MiB outside REGEX_WORK_MAX: a read that fits spends it only where it
 * weighs more than a share of what is left (HEAVY_READ_SHARE), so one heavy rule does not leave the rules after it
 * short, and a request that spends it reads for up to about 150 ms
 * more, the pool at the rate the budget is weighed at: one rule at the pool's edge over
 * 8 MiB of `src=` and 200 bytes takes 14 ms. The reads by two words' places spend a pool of their own beside it
 * (GAP_BUDGET), and the reads of an upload past what its test's weight reads another (UPLOAD_READ_BUDGET), so a
 * request reads for up to about 150 ms, 37 ms and 37 ms more in all — the PHP twin's WORDS_BUDGET_INTERPRETED
 */
export const WORDS_BUDGET = 18874368;

/**
 * the share of what the request may still spend on lean reads (Facts.leanLeft()) past which a read whole is heavy:
 * one that has a cheaper way, its two words' places or its words' starts where they cost less than its whole read,
 * takes it first, from that way's own pool (Kernel's #sideRead()), and reads whole only where the way ends short.
 * The budget is spent by every rule in turn, so one rule that weighs most of what is left would leave the rules
 * after it short. An upload's read past its weight (Facts.readUpload()) has one pool for all three, so there no read
 * is heavy — the PHP twin's HEAVY_READ_SHARE
 */
export const HEAVY_READ_SHARE = 4;

/**
 * what the reads by two words' places (Kernel's #gapRead()) may spend, a pool of their own, a quarter of
 * WORDS_BUDGET, outside REGEX_WORK_MAX: a read that fits spends it only where it weighs more than a share of what
 * is left (HEAVY_READ_SHARE), the reads by words' starts never, and a request that spends this pool reads for up to
 * about 37 ms more, at the rate the budget is weighed at. Measured at the pool's edge, a request takes 34 ms
 * more — the PHP twin's GAP_BUDGET_INTERPRETED
 */
export const GAP_BUDGET = WORDS_BUDGET / 4;

/**
 * what the reads of an upload past what its test's weight reads (Facts.readUpload(), Kernel.contents()) may spend, a
 * pool of their own, a quarter of WORDS_BUDGET, outside REGEX_WORK_MAX: every charge such a read makes is this pool's, never
 * the budget a value's read spends nor the words' or the gap's pool, so every rule reads as it would without them, and
 * a request that spends it reads for up to about 37 ms more, at the rate the budget is weighed at: about 150 ms,
 * 37 ms and 37 ms more in all, a start's runs weighed too (Kernel.leanWeighted()), so 32 rules whose starts each
 * read 30 spaces are weighed by them — the PHP twin's UPLOAD_READ_BUDGET_INTERPRETED
 */
export const UPLOAD_READ_BUDGET = WORDS_BUDGET / 4;

/**
 * what a byte weighs under a pattern without a quantifier (Kernel.widthWeighted()): one, and one more for every
 * WIDTH_ATOMS of its atoms (RegexGate.width()). Measured at 1 MiB where every byte starts, V8 takes 15.8 ms a MiB
 * for `[ab]` 149 times (3 a byte: 24.6 ms), 5.9 ms for `.` 299 times, 4.8 ms for `<abcd` over `<<<…`
 */
export const WIDTH_ATOMS = 64;

/**
 * the bytes of a needs() scan (Kernel's #lacks()) to a weighted byte (Facts.spendLean()): indexOf() reads a MiB for a
 * byte in 0.05 ms, a set of two in 0.1 ms, an eightieth of a weighted MiB
 */
export const NEEDS_SCAN_BYTES = 32;

/**
 * what one start of a pattern read a start at a time weighs beside what it reads (Kernel's #wordRead()), in weighted
 * bytes (LEAN_BASE): the call that runs it there and the search for the next place its word stands, or for the next
 * byte that ends it. V8 takes about 170 ns a start that fails at once (`on\w+=` over `on on on …`), 21 weighted
 * bytes — the PHP twin's WORD_START_WEIGHT
 */
export const WORD_START = 64;

/**
 * what one place of a word weighs in a read by two words' places (Kernel's #gapRead()) beside one for every 8 bytes
 * of the longer word, in weighted bytes (LEAN_BASE): the search for the next place, the step to it and the compare of
 * the word there; a search for the next byte the gap leaves out weighs as much. Measured at a place on every byte of
 * a MiB, V8 takes up to 40 ns a place, 5 weighted bytes — the PHP twin's GAP_PLACE_WEIGHT
 */
export const GAP_PLACE = 8;

/**
 * the bytes between a lean pattern's starts (Kernel.leanWeighted()) to a weighted byte: V8 passes a MiB without a
 * start in 0.46 ms at worst (`\bon\w+\s*=`, `union[\s/*]+select`, `<\?php\s+\w+` over one byte, cycled text and near
 * misses), an eighth of a weighted MiB
 */
export const LEAN_SCAN_BYTES = 8;

/**
 * what counting a lean pattern's start weighs (Kernel.leanWeighted()) beside its cost and LEAN_BASE: indexOf() finds
 * one in 7.6 ns at worst, a weighted byte
 */
export const LEAN_COUNT = 1;

/**
 * whether V8's linear engine runs here (node --enable-experimental-regexp-engine,
 * the `l` flag): it runs a pattern it takes in time linear in the subject,
 * so a quantified regex reads a value whole within REGEX_LINEAR_BUDGET. It
 * takes no `i`, which asciiFold() writes out, nor a count past what it
 * unrolls, a lookaround or a back-reference: such a pattern reads as without
 * the engine
 */
export const LINEAR_ENGINE = (() => {
	try {
		return new RegExp('', 'l') instanceof RegExp;
	} catch {
		return false;
	}
})();

/**
 * the body as sent that a platform module parses as its app does (Facts.raw(): WordPress's XML-RPC server) is kept up
 * to a byte past this, PHP's default post_max_size, as the PHP twin keeps php://input; past it the module's targets are
 * unread, refused on the handler the rule's other entries pin and where Kernel.REFUSE_UNREAD names the place, observed
 * elsewhere
 */
export const RAW_CAP = 8388608;

/**
 * a path segment shaped as a Windows short name (8.3: `WP-CON~1`, `UPLOAD~1.PHP`): a `~` and a digit in it — the PHP
 * twin's Facts::SHORT_NAME. A Node app routes by the URL, never by a file's name, so the kernel resolves none itself:
 * a reading holding one reads the script the adapter says runs (Facts' serverScript())
 */
const SHORT_NAME = /\/[^/]*~[0-9]/;

/**
 * a text with PHP's trim() set off its ends — never `\f` or `\xA0`, which JavaScript's trim() takes — by a scan from
 * either end: an end-anchored replace tries the anchor from every byte of an inner run of blanks, quadratic in it
 */
export const phpTrim = (value) => {
	const trimmed = (code) => code === 0x20 || code === 0x09 || code === 0x0A || code === 0x0D || code === 0x00 || code === 0x0B;
	let start = 0;
	let end = value.length;
	while (start < end && trimmed(value.charCodeAt(start))) {
		start++;
	}
	while (end > start && trimmed(value.charCodeAt(end - 1))) {
		end--;
	}
	
	return start === 0 && end === value.length ? value : value.slice(start, end);
};

/**
 * The members a platform's kernel module has, each a function — the PHP twin's Platform interface: the vocabulary
 * only its app gives a request a meaning in (frame targets, decode steps, the requests a request carries inside it,
 * the JSON types it reads). Given to Kernel and Facts (their `platforms`), it is asked where the core's own reading
 * ends; a kernel without it drops its rules at the pull and reads none of its words.
 *
 *   name()                    the word X-Shield-Platforms names it by
 *   targets()                 its frame targets (`rest`): named, no prefix; each selects the handler a request reaches
 *   values(target, facts)     one of its targets' values over the request, as byte strings; [] when it has none
 *   decodes(step)             whether a decode step is one of its own and well formed
 *   decode(step, value)       [the values it yields, whether it read only part of the value]
 *   subRequests(facts)        [the Facts inside this one that reach handlers of their own (a batch), whether some went unread]
 *   reaches(rule, facts)      whether those it could not read may have reached a vpatch
 *   jsonType(contentType)     whether its app reads a body of this type as JSON where the core does not
 *   appMethod(facts)          the method its app runs the request as where that differs from the one sent; null = as sent
 *
 * and, optional: appMethods(facts), the methods its app may run the request as beside appMethod()'s where the server
 * decides which runs (Facts' appMethods()); routesElsewhere(facts), whether its app hands the request to a handler of
 * its own whatever the path names (WordPress's REST route), so no sign-in path passes it — a module without it says so
 * by any of its frame targets holding a value; namesHandler(rule, facts), whether a rule names a handler of its app by
 * the URL that reaches it, beside its frame targets (Kernel.namesHandler()) — a module without it is taken to say yes;
 * parseInput(raw), a query's or a urlencoded body's bytes as its app parses them (requestInput(): WordPress's PHP);
 * parseCut(raw, whole, most), the same as [the fields, the cut: false where it read every pair, true where nothing
 * says what it did not read, else the pairs not read — an object keyed by their parameters, or one that answers for
 * them: names(key), fields(key) for what a site may hold of a key they name (Kernel.kept()), and text() for a rule
 * on the whole body]; `whole` for a body its app reads past a NUL, `most` the bytes whose pairs it may read — a
 * module without it is taken to read every pair; parseCookies(header), a Cookie header's bytes as its app reads
 * them (requestBags(): PHP's $_COOKIE) — a module without it leaves the cookies as the host has them;
 * decidesMethods(facts), whether it names the handler the request reached and every method that handler runs as (a
 * dispatch), so a HEAD runs as GET only where its appMethods() say so (Kernel.values()) — a module without it says no
 */
export const PLATFORM_MEMBERS = ['name', 'targets', 'values', 'decodes', 'decode', 'subRequests', 'reaches', 'overflows', 'jsonType', 'appMethod'];

/** whether a value is a platform module (PLATFORM_MEMBERS): anything else in a `platforms` list is ignored */
export const isPlatform = (value) => value !== null && typeof value === 'object' && PLATFORM_MEMBERS.every((member) => typeof value[member] === 'function');

/** platformsOf()'s answer for each list, kept while the list lives: a list's entries are checked once (isPlatform()) */
const platformLists = new WeakMap();

/**
 * a `platforms` list as the kernel reads it: its platform modules, nothing else — kept per list, and a kept list is its
 * own answer, so Facts' list and the kernel's are never checked again
 */
const platformsOf = (platforms) => {
	if (Array.isArray(platforms) === false) {
		return [];
	}
	let modules = platformLists.get(platforms);
	if (modules === undefined) {
		modules = platforms.filter(isPlatform);
		platformLists.set(platforms, modules);
		platformLists.set(modules, modules);
	}
	
	return modules;
};

/** what the host's log calls a `platforms` entry that is no module: a string as written, anything else by its type */
const nameOf = (value) => {
	if (typeof value === 'string') {
		return JSON.stringify(value.slice(0, 64));
	}
	
	return value === null ? 'null' : (typeof value === 'object' ? (value.constructor?.name ?? 'object') : typeof value);
};

/**
 * A Content-Type's media type as PHP's SAPI reads it to decide whether it parses the body (sapi_read_post_data()): cut
 * at the first `;`, `,` or space, lower case, nothing trimmed — a leading space, or a tab before the parameters, is a
 * type PHP knows by no name — the PHP twin's Facts::mediaType()
 */
export const mediaType = (contentType) => {
	const text = String(contentType ?? '');
	const at = text.search(/[; ,]/);
	
	return asciiLower(at === -1 ? text : text.slice(0, at));
};

/** a Content-Type's charset parameter, unquoted, trimmed, lower case; '' where it names none */
const charsetOf = (contentType) => {
	const found = /;\s*charset\s*=\s*(?:"([^"]*)"|([^;\s]*))/i.exec(String(contentType ?? ''));
	
	return found === null ? '' : asciiLower(phpTrim(found[1] ?? found[2] ?? ''));
};

/** the charsets in which a body's bytes are the text its app reads: none named (body-parser's default, UTF-8), UTF-8 and ASCII */
const PLAIN_CHARSETS = ['', 'utf-8', 'utf8', 'us-ascii', 'ascii'];

/**
 * Bytes in another charset as their text, as a framework decodes them by the charset the request names (body-parser's
 * iconv-lite); a charset Node's decoder does not know (utf-7) leaves them as sent
 */
const decodedAs = (bytes, contentType) => {
	try {
		return new TextDecoder(charsetOf(contentType)).decode(bytes);
	} catch {
		return bytes;
	}
};

/** a Content-Type's media type as a Node framework reads it (the content-type package) and WordPress's REST server: cut at a `;`, trimmed, lower case */
const trimmedType = (contentType) => asciiLower(phpTrim(String(contentType ?? '').split(';')[0]));

/**
 * Whether a Content-Type names a media type to WordPress's REST server (WP_REST_Request::get_content_type()): a slash
 * in it, read no further than a `;` past its first byte — the PHP twin's restType() with a `/`
 */
const namesType = (contentType) => {
	const text = String(contentType ?? '');
	const at = text.indexOf(';');
	
	return (at <= 0 ? text : text.slice(0, at)).includes('/');
};

/**
 * A body a host kept as bytes — a Buffer, a typed array, a DataView, an ArrayBuffer — as a Buffer over them, else
 * null: bytes are the body as sent, never a document or fields a framework parsed
 */
const bytesOf = (value) => {
	if (ArrayBuffer.isView(value)) {
		return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
	}
	
	return value instanceof ArrayBuffer ? Buffer.from(value) : null;
};

/** a reader that runs once: every later call has its first answer, or its first throw */
const once = (read) => {
	let state = null;
	
	return (...given) => {
		if (state === null) {
			try {
				state = {answer: read(...given)};
			} catch (error) {
				state = {error};
			}
		}
		if (Object.hasOwn(state, 'error')) {
			throw state.error;
		}
		
		return state.answer;
	};
};

/**
 * Whether a body of this content type is a form, read either way (mediaType(), the framework's): a form one reading
 * names is a form the app may have parsed
 */
export const formType = (contentType) => [mediaType(contentType), trimmedType(contentType)]
	.some((type) => type === 'application/x-www-form-urlencoded' || type === 'multipart/form-data');
	
/**
 * Whether a body of this content type is JSON to a rule: `application/json` or a `+json` type read either way
 * (mediaType(), the framework's), or one a platform module given reads as JSON (jsonType())
 */
export const jsonType = (contentType, platforms = []) => [mediaType(contentType), trimmedType(contentType)]
	.some((type) => type === 'application/json' || type.endsWith('+json')) || platformsOf(platforms).some((platform) => platform.jsonType(contentType));
	
/** a text as its UTF-8 bytes, a character a byte: one whose UTF-8 length is its length is ASCII alone, its own bytes */
const toBytes = (value) => {
	const text = String(value ?? '');
	
	return Buffer.byteLength(text, 'utf8') === text.length ? text : Buffer.from(text, 'utf8').toString('latin1');
};
const fromBytes = (bytes) => Buffer.from(String(bytes ?? ''), 'latin1').toString('utf8');
/** a byte buffer's ASCII capitals folded in place, in one pass: latin1 letters stay, as PCRE leaves them */
const foldBytes = (bytes) => {
	for (let at = 0; at < bytes.length; at++) {
		const byte = bytes[at];
		if (byte >= 65 && byte <= 90) {
			bytes[at] = byte | 32;
		}
	}
	
	return bytes;
};

/** whether a text holds a character past 0xFF: no byte string, which a pass over latin1 bytes would cut */
const pastLatin1 = (text) => /[^\x00-\xff]/.test(text);

/**
 * A value with its ASCII capitals folded, only ASCII ones — toLowerCase() would fold latin1 letters PCRE leaves alone. A
 * long byte string is folded natively where it holds no latin1 capital, else in one pass over its bytes (foldBytes()):
 * a run of capitals at a time costs a call each, and `aA` written over 8 MiB is four million of them
 */
export const asciiLower = (value) => {
	if (value.length < FOLD_PASS_MIN || pastLatin1(value)) {
		return value.replace(/[A-Z]+/g, (run) => run.toLowerCase());
	}
	const lower = value.toLowerCase();
	// unchanged, or changed only in ASCII: toLowerCase() folds a latin1 capital (0xC0-0xDE) too, which PCRE leaves alone
	if (lower === value || /[\xc0-\xde]/.test(value) === false) {
		return lower;
	}
	
	return foldBytes(Buffer.from(value, 'latin1')).toString('latin1');
};

/** where a needle sits in a subject, ASCII case folded: the subject folded in one pass over its bytes, and searched as bytes */
const foldedIndexOf = (subject, needle) => foldBytes(Buffer.from(subject, 'latin1')).indexOf(Buffer.from(asciiLower(needle), 'latin1'));

/** each byte's value as a hex digit, -1 for any other byte (Facts.decodeOnce()) */
const HEX_DIGITS = (() => {
	const digits = new Int8Array(256).fill(-1);
	for (let at = 0; at < 16; at++) {
		digits['0123456789abcdef'.charCodeAt(at)] = at;
		digits['0123456789ABCDEF'.charCodeAt(at)] = at;
	}
	
	return digits;
})();

/** what compiled() holds, by the floor's mark, the case flag and the pattern */
const compiledPatterns = new Map();

/**
 * A pattern compiled once, its dots and spaces as PCRE reads them
 * (Kernel.pcreDots(), pcreSpaces()), one the gate keeps only at the floor
 * (`floor`, RegexGate.floorOnly()) its dots alone, as the floor compiles it:
 * `\S` inside a class, which no class can hold written out, stays V8's. The
 * kernel's rules and the gate's V8 check share it, so whichever asks first
 * compiles; it throws where V8 refuses the pattern. The cache is dropped
 * past 200, far more than a ruleset holds
 */
const compiled = (value, ci, floor = false) => {
	const name = (floor ? 'f' : '') + (ci ? 'i:' : ':') + value;
	let pattern = compiledPatterns.get(name);
	if (pattern === undefined) {
		pattern = new RegExp(floor ? Kernel.pcreDots(value) : Kernel.pcreSpaces(Kernel.pcreDots(value)), ci ? 'i' : '');
		if (compiledPatterns.size > 200) {
			compiledPatterns.clear();
		}
		compiledPatterns.set(name, pattern);
	}
	
	return pattern;
};

/**
 * Whether a pattern reads the subject's end — an unescaped `$`, or `\b` /
 * `\B`, outside a character class (the dialect is RE2's: no lookarounds).
 * Only such a pattern can match differently at the 1 KiB cut than it would
 * on the whole subject
 */
const readsTheEnd = (pattern) => {
	let inClass = false;
	for (let i = 0; i < pattern.length; i++) {
		const char = pattern[i];
		if (char === '\\') {
			if (inClass === false && (pattern[i + 1] === 'b' || pattern[i + 1] === 'B')) {
				return true;
			}
			i++;
		} else if (inClass) {
			inClass = char !== ']';
		} else if (char === '[') {
			inClass = true;
		} else if (char === '$') {
			return true;
		}
	}
	
	return false;
};

/** The roles a host told as a mark is read by them (Facts.rolesOf()): the names, the longest one's length, the pattern of a claim in a text */
class Roles {
	constructor(names) {
		this.names = names;
		this.longest = Math.max(...names.map((name) => name.length));
		const any = names.map((name) => name.replace(/\./g, '\\.')).join('|');
		// `role`, the rest of its key, `:` or `=`, then the name: at once, or as one of a list's; a name is no part of a longer word
		const before = String.raw`role[a-z0-9_]{0,24}["']?[\t\n\r ]{0,4}[:=][\t\n\r ]{0,4}(?:["']?|\[[^\]]{0,256}?(?<![A-Za-z0-9_-]))`;
		this.claim = new RegExp(`${before}(${any})(?![A-Za-z0-9_-])`, 'i');
	}
}

/**
 * What the adapter tells the kernel about the request, every string a byte
 * string. The kernel never reads a request object; the adapters below build
 * Facts from Koa, Express or a plain node:http request
 */
export class Facts {
	#body = null;
	#bodyRead = false;
	#bodyCapped = false;
	#bodyReader;
	#lowered = new Map();
	#can;
	#nonce;
	#kses;
	#fileReader;
	#fileContents = new Map();
	#rawSource;
	#raw = null;
	#rawRead = false;
	/** the JSON document as the adapter handed it (undefined for none), what json() read, whether it went unread, and whether the kernel read the body itself */
	#jsonGiven;
	#json = null;
	#jsonRead = false;
	#jsonUnread = false;
	#jsonOwn = false;
	/** the host's form as handed over — its fields, or a reader of them — what `form` read of it, its cut (queryCut's shape) and whether the reader threw */
	#formGiven;
	#form = {};
	#formRead = false;
	#formCut = false;
	#formThrew = false;
	/** the reader of a body the app parses as a form on PUT, PATCH and DELETE alone (formFields()), what it read, its cut and whether it threw */
	#fieldsReader;
	#fields = null;
	#fieldsCut = false;
	#fieldsThrew = false;
	/** the script the server says runs (serverScript()); '' where the host does not say */
	#serverScript = '';
	/** the caller the request stands as until its handler signs one in (stood()); null where the host tells one caller */
	#standing = null;
	/** the request URI as the host handed it, every byte of it: what wholeUri() decodes once */
	#sentUri = '/';
	/** the host's answers, by question: a rule judged twice asks once */
	#answers = new Map();
	/** the budget spent so far (spend()); a sub-request's and a copy's is its request's */
	#spent = 0;
	/** the work count spent so far (spendWork()); a sub-request's and a copy's is its request's */
	#workSpent = 0;
	/** the limits the request is judged under (limitWith()); a sub-request's and a copy's are its request's */
	#limits = null;
	/** the work count the request may spend (limits()); a sub-request's and a copy's is its request's */
	#workBudget = WORK_BUDGET;
	/** the upload bytes spent so far (spendFile()); a sub-request's and a copy's is its request's */
	#fileSpent = 0;
	/** what the count decoded of its own so far (spendSpared()); a sub-request's and a copy's is its request's */
	#sparedSpent = 0;
	/**
	 * the bytes quantified regexes read whole so far (spendRegex(), spendLean()), without and with the linear engine and
	 * lean, the same by the spellings and path readings beyond the URI decoded whole, and `work`, every read as
	 * REGEX_WORK_MAX counts it; a sub-request's and a copy's is its request's
	 */
	#regexSpent = {whole: 0, linear: 0, extraWhole: 0, extraLinear: 0, lean: 0, extraLean: 0, work: 0};
	/** the weighted bytes the reads by words' starts spent so far (spendWords()); a sub-request's and a copy's is its request's */
	#wordsSpent = 0;
	/** the weighted bytes the reads by two words' places spent so far (spendGap()); a sub-request's and a copy's is its request's */
	#gapSpent = 0;
	/** the weighted bytes the reads of an upload past its weight spent so far (readUpload()); a sub-request's and a copy's is its request's */
	#uploadReadSpent = 0;
	/** whether a read of an upload past its weight runs (readUpload()): every regex charge is its pool's then */
	#uploadRead = false;
	/** what each upload was charged the upload budget so far (spendFile()), by its path */
	#fileCharged = new Map();
	/**
	 * the weighted upload bytes the tests scanned so far, each in full (spendFile()); a sub-request's and a copy's is its
	 * request's
	 */
	#fileRead = 0;
	/** what was computed once for this request (kept()): what judge() read, tally() reads again for free */
	#kept = new Map();
	
	/** the uri as the adapter received it, before the decoding — what a report names */
	static RAW_URI_MAX = 2048;
	
	/** the bytes of the host's token for a browser session (who) a request keeps at most: a longer one is none */
	static WHO_MAX = 256;
	
	/** the capability a vpatch's `lacks:` asks of the host's `staff` alone (can()) */
	static STAFF = 'staff';
	
	/** the role names a host tells at most (rolesOf()), and one of them: 3 to 64 plain characters, a blank only inside */
	static ROLES_MAX = 16;
	static ROLE = /^[A-Za-z0-9_.:-][A-Za-z0-9_.: -]{1,62}[A-Za-z0-9_.:-]$/;
	/** the lists of roles read already, by the list a host gave */
	static #rolesRead = new WeakMap();
	
	/**
	 * The roles a host says carry an administrator's rights, as a mark is read by them (Kernel.markOf()): the names in
	 * ASCII lower case, each once, ROLES_MAX at most, the longest one's length, and the pattern that finds a claim
	 * inside a text — `role… :` or `role… =`, then a name, alone or in a list. null for none. Read once for a list:
	 * an adapter hands every request the same one
	 */
	static rolesOf(given) {
		if (given instanceof Roles) {
			return given;
		}
		if (Array.isArray(given) === false) {
			return null;
		}
		if (Facts.#rolesRead.has(given) === false) {
			const names = [];
			for (const name of given) {
				const lower = typeof name === 'string' && Facts.ROLE.test(name) ? asciiLower(name) : '';
				if (lower !== '' && names.length < Facts.ROLES_MAX && names.includes(lower) === false) {
					names.push(lower);
				}
			}
			Facts.#rolesRead.set(given, names.length === 0 ? null : new Roles(names));
		}
		
		return Facts.#rolesRead.get(given);
	}
	
	/** the largest size a report's body_bytes names (bodyBytes()): 1 GiB, past any upload limit a site sets */
	static BODY_BYTES_MAX = 1073741824;
	
	/**
	 * @param {{method?: string, uri?: string, ua?: string, ip?: string, authed?: boolean, user?: string, body?: (() => [string, boolean])|null,
	 *   query?: object, form?: object|((limit: number) => [object, boolean]), json?: any, cookies?: object, headers?: object, files?: object,
	 *   queryCut?: boolean|object, fields?: ((limit: number) => [object, boolean|object])|null,
	 *   can?: ((capability: string) => boolean|null)|null, nonce?: ((action: string, value: string) => boolean|null)|null,
	 *   callerKnown?: boolean, kses?: ((value: string) => boolean|null)|null, uploads?: object,
	 *   fileReader?: ((path: string, max: number, head?: boolean) => string|Uint8Array|number|null)|null,
	 *   jsonUnread?: boolean, platforms?: object[],
	 *   options?: object}} facts
	 *   uri/ua raw as received (the uri is read here by decodeUri()), ip an address
	 *   (anything else is kept as '' — see address()), body a lazy reader of [byte string, capped];
	 *   query/form/json/cookies as the framework parsed them, headers by lowercase name, files field => the upload's name(s);
	 *   form may be a reader instead, run once when the form is first read, with the bytes it may parse (limits()'
	 *   raw_cap): [the fields, the cut]; a reader that throws leaves the form unread;
	 *   queryCut the query's cut: false where every pair was read, the pairs past the ones read — an object keyed by
	 *   their parameters, or one that answers for them (Kernel.named(), Kernel.kept()) — true where nothing says which
	 *   lie past. A parameter so past is read where the cut reads it (kept()); where it does not, what a rule asks of it
	 *   is unanswered where no value read passes (Kernel.condition()), as it is of a form so cut;
	 *   fields a reader, as form's, of a body the app parses as a form only when it runs the request as PUT, PATCH or
	 *   DELETE (formFields()): WordPress's REST server, for a body that names no media type; null for none;
	 *   json left out, the body as sent (raw) is read as JSON where it parses and is no form (json()); a function answering
	 *   [document, unread] is a copy's, read once when a json: target asks;
	 *   can/nonce the host's answers for a vpatch, sync — null (or a Promise) is no answer;
	 *   callerKnown false when the host cannot tell who the caller is: `authed` is then a guess, and what depends
	 *   on it — a vpatch's anonymous or lacks:, a threat address — only observes;
	 *   kses whether the host's HTML filter would change a value (a vpatch's unsafe_html), sync — null is no answer;
	 *   uploads field => the upload's path or handle, nested as files nests the names; fileReader its bytes, sync, or
	 *   its length when it is longer than `max` (left unread), with `head` true its first `max` bytes where it reads a
	 *   head (fileHead()) — null (or a Promise) is no answer, and with no reader
	 *   every upload's contents are unanswered;
	 *   jsonUnread true when the body is JSON the host did not hand over parsed and the app may still decode (the
	 *   PHP twin's body past JSON_CAP): its json: conditions are unread for the visitor's size, refused by a blocking
	 *   vpatch, and a WordPress batch's sub-requests are unread too. A
	 *   framework's parser past its own limit answers 413 before the routes, so the adapters below never set it;
	 *   platforms the platform modules the kernel was given (Kernel's `platforms`), anything else ignored;
	 *   options what a platform module reads of the host, by the module's own key (WordPress's REST prefix);
	 *   request the host's request bag (PHP's $_REQUEST behind a proxy that has one), whose values a request: target reads
	 *   beside the query's and the form's; null where the host has none;
	 *   raw the body as sent whatever its type (raw()) — a Buffer, the text the framework kept, or a function answering
	 *   either — null where the host kept none;
	 *   serverScript the script the server says runs, in the path's spelling (the PHP twin's SCRIPT_NAME, read by its
	 *   serverScriptOf()); a Node host has none, and '' reads the path alone;
	 *   standing the caller the request stands as until its handler signs one in — who code outside a handler runs as
	 *   (WordPress's user at plugins_loaded) — as {authed, can, nonce, session}; null where the host tells one caller (stood());
	 *   session whether the host proved the caller by a browser session it checked (a session cookie): false for a
	 *   credential the client sends itself — an API token, a password in a header — whose Sec-Fetch-Site is the client's
	 *   own word; null where the host does not say. Only true confirms a step back (Kernel's stepBack());
	 *   who the host's opaque token for the browser session that sent the request (WordPress: a keyed hash of the login
	 *   cookie), never read but to tell one session from another: a refusal keeps an offer for it (Kernel's #offered()),
	 *   and only the same token confirms it (Kernel's stepBack()); at most WHO_MAX bytes, '' or longer is none; null
	 *   where the host has none;
	 *   caseless true where the host routes a path without case (Express's and koa-router's default): a `path` condition
	 *   then reads it without case whatever its `ci`;
	 *   roles the names of the roles that carry an administrator's rights on this host (WordPress's `administrator`), as
	 *   a request spells them: a request that names one carries a mark (Kernel.markOf()). Read by rolesOf(); none where
	 *   the host gives none;
	 *   staff whether the signed-in caller is one of the people who run the site (WordPress: who may edit posts): false
	 *   for a member who only has an account, null where the host does not say. A member is armed as a visitor is
	 *   (Kernel's arm()), and `lacks:staff` is answered by this alone (can())
	 */
	constructor({method = 'GET', uri = '/', ua = '', ip = '', authed = false, user = '', body = null,
		query = {}, form = {}, json = null, cookies = {}, headers = {}, files = {}, can = null, nonce = null, callerKnown = true,
		kses = null, uploads = {}, fileReader = null, jsonUnread = false, platforms = [], options = {}, request = null, raw = null, serverScript = '',
		standing = null, session = null, who = null, caseless = false, queryCut = false, fields = null, roles = null, staff = null} = {}) {
		// a method given empty stays empty, as the PHP twin keeps it (a batch's item may name one)
		this.method = String(method ?? 'GET');
		this.rawUri = String(uri || '/').slice(0, Facts.RAW_URI_MAX);
		this.#sentUri = Facts.bytes(uri || '/');
		this.uri = Facts.decodeUri(this.#sentUri);
		this.ua = Facts.bytes(ua);
		this.ip = Facts.address(ip);
		this.authed = authed === true;
		// a boolean is never a user: `ctx.isAuthenticated() && ctx.state.user.id`
		// answers false for every guest, and the key "false" would put them all
		// under one user-keyed counter (the PHP twin takes `string $user`)
		this.user = typeof user === 'boolean' || user === null || user === undefined ? '' : String(user);
		this.#bodyReader = typeof body === 'function' ? body : null;
		// anything that is not an object reads as an empty bag
		const bag = Facts.#bag;
		this.query = bag(query);
		this.queryCut = Facts.#cutOf(queryCut);
		this.#formGiven = form;
		this.#fieldsReader = typeof fields === 'function' ? fields : null;
		this.#jsonUnread = jsonUnread === true;
		this.#jsonGiven = json ?? undefined;
		this.cookies = bag(cookies);
		this.headers = bag(headers);
		this.files = bag(files);
		this.#can = typeof can === 'function' ? can : null;
		this.#nonce = typeof nonce === 'function' ? nonce : null;
		this.callerKnown = callerKnown !== false;
		this.#kses = typeof kses === 'function' ? kses : null;
		this.uploads = bag(uploads);
		this.#fileReader = typeof fileReader === 'function' ? fileReader : null;
		this.platforms = platformsOf(platforms);
		this.options = bag(options);
		this.request = request !== null && typeof request === 'object' ? request : null;
		this.#rawSource = raw;
		this.#serverScript = typeof serverScript === 'string' ? Facts.bytes(serverScript) : '';
		// anything but a boolean is the host not saying
		this.session = typeof session === 'boolean' ? session : null;
		this.who = typeof who === 'string' && who !== '' && Buffer.byteLength(who, 'utf8') <= Facts.WHO_MAX ? who : null;
		this.caseless = caseless === true;
		this.roles = Facts.rolesOf(roles);
		// anything but a boolean is the host not saying
		this.staff = typeof staff === 'boolean' ? staff : null;
		// signed in only when `authed` is true, each answer a function or none, `session` and `staff` as the host said them
		this.#standing = standing !== null && typeof standing === 'object'
			? {authed: standing.authed === true, can: typeof standing.can === 'function' ? standing.can : null,
				nonce: typeof standing.nonce === 'function' ? standing.nonce : null,
				session: typeof standing.session === 'boolean' ? standing.session : null,
				staff: typeof standing.staff === 'boolean' ? standing.staff : null}
			: null;
		/** the request a sub-request came in, whose superglobals its handler reads too (derived()) */
		this.outer = null;
		/** the request whose budget and decoded values this one shares — its batch, the request it copies; null for a request of its own */
		this.root = null;
	}
	
	/**
	 * This request as the caller it stands as (the constructor's `standing`): known, signed in as that caller is, the
	 * host's answers theirs — what a rule whose code runs outside a handler is judged as (Kernel.callerOf()). Every read
	 * goes through this request, as for withPlatforms(), and the budgets are this request's. This request itself where
	 * the host told one caller
	 */
	stood() {
		if (this.#standing === null) {
			return this;
		}
		
		return this.kept('stood', () => {
			const standing = this.#standing;
			const copy = new Facts({method: this.method, ip: this.ip, authed: standing.authed, user: this.user, body: () => [this.body(), this.bodyWasCapped()],
				query: this.query, queryCut: this.queryCut, form: () => this.#formHanded(), fields: this.#fieldsHanded(),
				json: () => [this.json, this.jsonUnread], cookies: this.cookies, headers: this.headers,
				files: this.files, can: standing.can, nonce: standing.nonce, callerKnown: true, session: standing.session, who: this.who,
				kses: (value) => this.htmlUnsafe(value), uploads: this.uploads,
				fileReader: this.#handedReader(),
				platforms: this.platforms, options: this.options, request: this.request, serverScript: this.#serverScript, caseless: this.caseless,
				roles: this.roles, staff: standing.staff,
				// already bytes: handed over as such, never encoded again
				raw: () => (this.raw() === null ? null : Buffer.from(this.raw(), 'latin1'))});
			// as this request holds them: the constructor would read the uri once more and cut it to RAW_URI_MAX
			copy.uri = this.uri;
			copy.rawUri = this.rawUri;
			copy.#sentUri = this.#sentUri;
			copy.ua = this.ua;
			copy.outer = this.outer;
			copy.root = this.root ?? this;
			
			return copy;
		});
	}
	
	/**
	 * This request as the caller known for it: the one the host tells where it can tell one, else the one the request
	 * stands as (stood()) — whom the threat section, a match rule's report and a rate rule's are told by
	 */
	known() {
		return this.callerKnown ? this : this.stood();
	}
	
	/**
	 * The request as the client sent it: the one a sub-request came in or a copy was made of, this one where it is that
	 * request — whose headers and method the browser wrote, never a batch item's own nor the method an app runs it as
	 * (Kernel's #offered()) — the PHP twin's sent()
	 */
	sent() {
		return this.root ?? this;
	}
	
	/**
	 * A request inside this one as the handler it reaches sees it — a platform module shapes it (a WordPress batch's
	 * sub-request): its method, URI (raw: read here by decodeUri()), query, form, JSON body and headers (lowercase names),
	 * and this request's caller, host answers, platforms and options, whom the platform runs it as. Its handler also
	 * reads the superglobals, which stay this request's: its cookies, uploads, query, form and headers count beside
	 * the sub-request's own (Kernel.values()), and its host is this request's. `sentUri` is its URI as the request sent it,
	 * where that differs from the URI read; `options` what a module reads of this handler over this request's options
	 * (WordPress's route as its REST server matched it), a null value taking the request's own out (the PHP twin's derived())
	 */
	derived(method, uri, query, form, json, headers, sentUri = uri, options = {}) {
		const sub = new Facts({method, uri, ip: this.ip, authed: this.authed, user: this.user, query, form, json, headers, can: this.#can,
			nonce: this.#nonce, callerKnown: this.callerKnown, kses: this.#kses, platforms: this.platforms, options: {...this.options, ...options},
			standing: this.#standing, session: this.session, who: this.who, caseless: this.caseless, roles: this.roles, staff: this.staff});
		sub.#sentUri = Facts.bytes(sentUri || '/');
		// the caller's own user agent, already bytes
		sub.ua = this.ua;
		sub.outer = this;
		// a batch's thousand sub-requests spend their request's one budget
		sub.root = this.root ?? this;
		
		return sub;
	}
	
	/**
	 * This request read with other platform modules — a kernel's, when the adapter handed Facts fewer (Kernel's
	 * judge(), tally()). Every read goes through this request, so its body, uploads and the host's answers are read
	 * once whichever asks, and what a report says of the body holds for both. One copy per module set: judge() and
	 * tally() read the same one, so what the first read the second has
	 */
	withPlatforms(platforms) {
		const names = platformsOf(platforms).map((platform) => platform.name()).join(',');
		
		return this.kept(`with:${names}`, () => {
			const copy = new Facts({method: this.method, ip: this.ip, authed: this.authed, user: this.user, body: () => [this.body(), this.bodyWasCapped()],
				query: this.query, queryCut: this.queryCut, form: () => this.#formHanded(), fields: this.#fieldsHanded(),
				json: () => [this.json, this.jsonUnread], cookies: this.cookies, headers: this.headers,
				files: this.files, can: (capability) => this.can(capability), nonce: (action, value) => this.nonceValid(action, value),
				callerKnown: this.callerKnown, kses: (value) => this.htmlUnsafe(value), uploads: this.uploads,
				fileReader: this.#handedReader(),
				platforms, options: this.options, request: this.request, serverScript: this.#serverScript, standing: this.#standing, session: this.session,
				who: this.who, caseless: this.caseless, roles: this.roles, staff: this.staff,
				// already bytes: handed over as such, never encoded again
				raw: () => (this.raw() === null ? null : Buffer.from(this.raw(), 'latin1'))});
			// as this request holds them: the constructor would read the uri once more and cut it to RAW_URI_MAX
			copy.uri = this.uri;
			copy.rawUri = this.rawUri;
			copy.#sentUri = this.#sentUri;
			copy.ua = this.ua;
			copy.outer = this.outer;
			copy.root = this.root ?? this;
			
			return copy;
		});
	}
	
	/**
	 * This request without the parameters named: gone from its query, its form, its request bag and the top level of
	 * its JSON body; every other read goes through this request, as for withPlatforms(), and its budgets are this
	 * request's. What a machine's block is judged again on for a request that signs in (Kernel's #asideFor()) — the
	 * PHP twin's without()
	 */
	without(names) {
		return this.kept(`without:${names.join('\0')}`, () => {
			const drop = (bag) => Object.fromEntries(Object.entries(bag).filter(([name]) => names.includes(name) === false));
			// read when the copy is: the top level of the document without the names
			const json = () => [this.json !== null && typeof this.json === 'object' && Array.isArray(this.json) === false ? drop(this.json) : this.json, this.jsonUnread];
			const copy = new Facts({method: this.method, ip: this.ip, authed: this.authed, user: this.user, body: () => [this.body(), this.bodyWasCapped()],
				query: drop(this.query), queryCut: Facts.#cutWithout(this.queryCut, drop), form: () => this.#formHanded(drop, true),
				fields: this.#fieldsHanded(drop, true),
				json, cookies: this.cookies, headers: this.headers, files: this.files,
				can: (capability) => this.can(capability), nonce: (action, value) => this.nonceValid(action, value), callerKnown: this.callerKnown,
				kses: (value) => this.htmlUnsafe(value), uploads: this.uploads,
				fileReader: this.#handedReader(),
				platforms: this.platforms, options: this.options, request: this.request === null ? null : drop(this.request), serverScript: this.#serverScript,
				standing: this.#standing, session: this.session, who: this.who, caseless: this.caseless, roles: this.roles, staff: this.staff,
				// already bytes: handed over as such, never encoded again
				raw: () => (this.raw() === null ? null : Buffer.from(this.raw(), 'latin1'))});
			// as this request holds them: the constructor would read the uri once more and cut it to RAW_URI_MAX
			copy.uri = this.uri;
			copy.rawUri = this.rawUri;
			copy.#sentUri = this.#sentUri;
			copy.ua = this.ua;
			copy.outer = this.outer;
			copy.root = this.root ?? this;
			
			return copy;
		});
	}
	
	/** anything that is not an object reads as an empty bag */
	static #bag(value) {
		return value !== null && typeof value === 'object' ? value : {};
	}
	
	/** a cut as handed over: true, the object naming the parameters past the pairs read, or false for anything else */
	static #cutOf(cut) {
		return cut === true || (cut !== null && typeof cut === 'object') ? cut : false;
	}
	
	/** a cut whose readings of the pairs it kept (Kernel.kept()) are each without the parameters `drop` takes from a bag (without()); what it names it names still */
	static #cutWithout(cut, drop) {
		if (typeof cut?.fields !== 'function') {
			return cut;
		}
		
		return {
			names: (name) => Kernel.named(cut, name),
			fields: (name) => Kernel.kept(cut, name)?.map(drop) ?? null,
			complete: cut.complete === true,
		};
	}
	
	/**
	 * The form as the host has it — a framework's parsed fields, PHP's $_POST — read once when first asked: the fields
	 * handed over, or what their reader answers. A reader that throws read nothing of a form that is there: no fields,
	 * and the form cut (formCut), never "no form". What a rule reads is formFields()
	 */
	/** whether the host handed the form's fields themselves, which cost nothing to read, and no reader of the body */
	get formHanded() {
		return typeof this.#formGiven !== 'function';
	}
	
	get form() {
		if (this.#formRead === false) {
			// before the reader runs: a module it asks back reads no fields, never the reader again
			this.#formRead = true;
			if (typeof this.#formGiven !== 'function') {
				this.#form = Facts.#bag(this.#formGiven);
			} else {
				try {
					const [fields, cut, threw] = this.#formGiven(this.limits().raw_cap);
					[this.#form, this.#formCut, this.#formThrew] = [Facts.#bag(fields), Facts.#cutOf(cut), threw === true];
				} catch {
					[this.#form, this.#formCut, this.#formThrew] = [{}, true, true];
				}
			}
		}
		
		return this.#form;
	}
	
	/** the cut of the host's form (form), as queryCut is the query's: what was asked of a parameter past the pairs read is not known */
	get formCut() {
		// read first: the reader says
		void this.form;
		
		return this.#formCut;
	}
	
	/** whether a form body on this method is the kernel's to parse (formFields()): PUT, PATCH and DELETE — the PHP twin's formMethod() */
	static formMethod(method) {
		return ['PUT', 'PATCH', 'DELETE'].includes(String(method).toUpperCase());
	}
	
	/**
	 * The form a rule reads: the host's (form), and where the app may run the request as PUT, PATCH or DELETE
	 * (formMethod(), appMethods()) the body it then parses as a form itself (the constructor's `fields`), the host's
	 * fields over the parsed ones, once when first asked — the PHP twin's form()
	 */
	formFields() {
		if (this.#fieldsReader === null || this.appMethods().some((method) => Facts.formMethod(method)) === false) {
			return this.form;
		}
		if (this.#fields === null) {
			try {
				const [fields, cut, threw] = this.#fieldsReader(this.limits().raw_cap);
				[this.#fields, this.#fieldsCut, this.#fieldsThrew] = [{...Facts.#bag(fields), ...this.form}, Facts.#cutOf(cut), threw === true];
			} catch {
				// an input that cannot be read leaves the host's fields, and what the app parses beside them unread
				[this.#fields, this.#fieldsCut, this.#fieldsThrew] = [this.form, true, true];
			}
		}
		
		return this.#fields;
	}
	
	/** the cut of the form a rule reads (formFields()), the host's and the parsed body's as one: what its conditions ask of a parameter past the pairs read is not known */
	get formUnread() {
		// read first: the readers say
		this.formFields();
		const [host, parsed] = [this.formCut, this.#fieldsCut];
		if (host === true || parsed === true) {
			return true;
		}
		
		if (host === false || parsed === false) {
			return host === false ? parsed : host;
		}
		
		// the parameters either names, and what both read of one: nothing where either reads none of a parameter it names
		return {
			names: (name) => Kernel.named(host, name) || Kernel.named(parsed, name),
			fields: (name) => {
				const [hosts, parseds] = [Kernel.kept(host, name), Kernel.kept(parsed, name)];
				
				return hosts === null || parseds === null ? null : [...hosts, ...parseds];
			},
		};
	}
	
	/** whether the form went unread because its reader threw: no cut the visitor's size made, so nothing pins it (Kernel's #patchedNow()) */
	get formThrew() {
		// read first: the readers say
		this.formFields();
		
		return this.#formThrew || this.#fieldsThrew;
	}
	
	/** this request's form as a copy's reader hands it on (stood(), withPlatforms(), without()), read when the copy's is */
	#formHanded(drop = (bag) => bag, dropped = false) {
		return [drop(this.form), dropped ? Facts.#cutWithout(this.formCut, drop) : this.formCut, this.#formThrew];
	}
	
	/** the reader a copy has for formFields(): this request's own reading, read when the copy's is; null where this request has none */
	#fieldsHanded(drop = (bag) => bag, dropped = false) {
		return this.#fieldsReader === null ? null
			: () => [drop(this.formFields()), dropped ? Facts.#cutWithout(this.formUnread, drop) : this.formUnread, this.formThrew];
	}
	
	/**
	 * The body as sent, whatever its type, as bytes — what a platform module parses the way its app does (WordPress's
	 * XML-RPC server reads the input whatever the Content-Type says) — read once when first asked, up to a byte past
	 * RAW_CAP, so a module still sees it run past; text the framework kept is its UTF-8; null where the host handed
	 * none or it cannot be read
	 */
	raw() {
		if (this.#rawRead === false) {
			this.#rawRead = true;
			try {
				const raw = typeof this.#rawSource === 'function' ? this.#rawSource() : this.#rawSource;
				// a character is at most three bytes: no more of a long text is encoded than the cap keeps
				const sent = bytesOf(raw);
				this.#raw = sent !== null ? sent.subarray(0, RAW_CAP + 1).toString('latin1')
					: (typeof raw === 'string' ? toBytes(raw.slice(0, RAW_CAP + 1)).slice(0, RAW_CAP + 1) : null);
			} catch {
				this.#raw = null;
			}
		}
		
		return this.#raw;
	}
	
	/**
	 * The JSON document a json: target reads: the one the adapter handed over, else the body as sent (raw()) where it
	 * parses as JSON (Kernel.json()) and is not multipart, whatever its Content-Type says — an app's handler decodes
	 * php://input or its raw body as it likes, a form's too. A body past JSON_CAP is not parsed: unread (jsonUnread), as
	 * the PHP twin's php://input past its cap. One nested past JSON_DEPTH that JSON.parse() reads is unread; null for
	 * none. Read once. What the kernel cannot read of a body it read itself (jsonOwn) is refused where Kernel.REFUSE_UNREAD
	 * names UNREAD_OWN, as the PHP twin refuses php://input past its cap
	 */
	get json() {
		this.#readJson();
		
		return this.#json;
	}
	
	/** whether the body is JSON the kernel did not read whole (json()): its json: conditions and a batch's sub-requests are unread */
	get jsonUnread() {
		this.#readJson();
		
		return this.#jsonUnread;
	}
	
	/**
	 * Whether the JSON body is the kernel's own reading of the request's body, the adapter having handed no document; a
	 * copy's and a sub-request's is its request's. A host that decodes no JSON may run an app that reads none: what the
	 * kernel cannot read of such a body — one past JSON_CAP or nested past JSON_DEPTH, a value its pattern does not read
	 * whole — is unread, refused where Kernel.REFUSE_UNREAD names UNREAD_OWN beside the place's own bits: the PHP twin
	 * decodes php://input whatever the host does, and refuses such a body unread
	 */
	get jsonOwn() {
		const root = this.root ?? this;
		root.#readJson();
		
		return root.#jsonOwn;
	}
	
	/** json() and jsonUnread, read once */
	#readJson() {
		if (this.#jsonRead) {
			return;
		}
		this.#jsonRead = true;
		// a copy's (stood(), withPlatforms(), without()): the request it was made from reads the body, once
		if (typeof this.#jsonGiven === 'function') {
			[this.#json, this.#jsonUnread] = this.#jsonGiven();
			
			return;
		}
		// an unread body has no document, as the PHP twin's json() has none
		if (this.#jsonUnread || this.#jsonGiven !== undefined) {
			this.#json = this.#jsonUnread ? null : this.#jsonGiven;
			
			return;
		}
		// PHP's reading, as the twin's jsonReader(): a multipart body is the form's, never the input's; a urlencoded one stays
		// the input a handler may decode as JSON
		const type = mediaType(this.headers['content-type']);
		const raw = type.startsWith('multipart/') ? null : this.raw();
		if (raw === null) {
			return;
		}
		// from here on the body is the kernel's own reading
		this.#jsonOwn = true;
		// past the cap or the count the kernel parses nothing: a JSON type's body, or another's that opens like a document, is
		// unread, as the PHP twin's php://input past them; another's is no document
		if (Facts.jsonTooLarge(raw, this.limits().json_cap)) {
			this.#jsonUnread = jsonType(this.headers['content-type'], this.platforms) || /^[ \t\n\r]*[{[]/.test(raw);
			
			return;
		}
		// a document nested past JSON_DEPTH is one the app's JSON.parse() still reads: unread
		const [json, deep] = Kernel.jsonNested(raw);
		this.#json = json;
		this.#jsonUnread = deep;
	}
	
	/**
	 * Whether a JSON text is past what the kernel parses: its bytes past `cap`, or past JSON_UNCOUNTED_MAX with its `[`,
	 * `{` and `,` past JSON_VALUES_MAX, counted no further than past it — the PHP twin's Facts::jsonTooLarge()
	 */
	static jsonTooLarge(text, cap = JSON_CAP) {
		if (text.length > cap) {
			return true;
		}
		if (text.length <= JSON_UNCOUNTED_MAX) {
			return false;
		}
		let count = 0;
		for (const byte of ['[', '{', ',']) {
			for (let at = text.indexOf(byte); at !== -1 && count <= JSON_VALUES_MAX; at = text.indexOf(byte, at + 1)) {
				count++;
			}
		}
		
		return count > JSON_VALUES_MAX;
	}
	
	/** whether the request's budget still covers a test of this cost, which is spent: false past DECODED_BUDGET, where the rest goes unread */
	spend(cost = 1) {
		const root = this.root ?? this;
		root.#spent += cost;
		
		return root.#spent <= DECODED_BUDGET;
	}
	
	/** the budget left: what a decode step need still build */
	remaining() {
		return Math.max(0, DECODED_BUDGET - (this.root ?? this).#spent);
	}
	
	/**
	 * whether the request's work count still covers this cost, which is spent: false past WORK_BUDGET, where the
	 * conditions left hold unread
	 */
	spendWork(cost) {
		const root = this.root ?? this;
		root.#workSpent += cost;
		
		return root.#workSpent <= root.#workBudget;
	}
	
	/** what the work count left (spendWork()): below zero once a cost ran past it */
	workLeft() {
		const root = this.root ?? this;
		
		return root.#workBudget - root.#workSpent;
	}
	
	/**
	 * The limits of the ruleset the request is judged under (Ruleset.limitsOf()), as the judge handed them
	 * (limitWith()); the shipped ones (Ruleset.LIMITS) before. A copy's and a sub-request's are its request's — the
	 * PHP twin's limits()
	 */
	limits() {
		return (this.root ?? this).#limits ?? Ruleset.LIMITS;
	}
	
	/** hands the request the limits of the ruleset it is judged under (Ruleset.limitsOf()), before a rule reads it */
	limitWith(limits) {
		const root = this.root ?? this;
		root.#limits = limits;
		root.#workBudget = limits.work_budget;
	}
	
	/**
	 * whether the request's upload budgets still cover a test of this cost, which is spent only then: an upload cut
	 * leaves the rest to the next. An upload's `path` is charged FILE_BUDGET once at the heaviest cost a test read it
	 * with, so every rule reading one upload holds what the costliest of them weighs it at; FILE_READS_BUDGET is charged
	 * the cost in full each time, as each test scans the upload again — the PHP twin's
	 */
	spendFile(cost, path = null) {
		const root = this.root ?? this;
		const charged = path === null ? 0 : (root.#fileCharged.get(path) ?? 0);
		if (cost - charged > FILE_BUDGET - root.#fileSpent) {
			return false;
		}
		// a test scans the upload whatever an earlier one held of it
		if (cost > FILE_READS_BUDGET - root.#fileRead) {
			return false;
		}
		root.#fileSpent += Math.max(0, cost - charged);
		root.#fileRead += cost;
		if (path !== null) {
			root.#fileCharged.set(path, Math.max(charged, cost));
		}
		
		return true;
	}
	
	/** the upload budget left: the most a test of weight 1 may still read, of `path` what was charged for it already too */
	fileRemaining(path = null) {
		const root = this.root ?? this;
		
		return FILE_BUDGET - root.#fileSpent + (path === null ? 0 : (root.#fileCharged.get(path) ?? 0));
	}
	
	/** whether what the count may decode of its own still covers this cost, which is spent only then (SPARED_DECODE_BUDGET) */
	spendSpared(cost) {
		const root = this.root ?? this;
		if (cost > SPARED_DECODE_BUDGET - root.#sparedSpent) {
			return false;
		}
		root.#sparedSpent += cost;
		
		return true;
	}
	
	/** what the count may still decode of its own (spendSpared()) */
	sparedRemaining() {
		return SPARED_DECODE_BUDGET - (this.root ?? this).#sparedSpent;
	}
	
	/**
	 * whether a quantified regex may read a subject of `bytes` whole, which is spent only then: `linear` against
	 * REGEX_LINEAR_BUDGET, else against REGEX_WHOLE_BUDGET, the bytes weighted by the pattern's cost there; a spelling
	 * or path reading beyond the URI decoded whole (`extra`) against budgets of its own, as large. The floor's read:
	 * what it costs (`work`) counts against REGEX_WORK_MAX, which never refuses it. A read of an upload past its weight
	 * (readUpload()) reads nothing whole here: these budgets are the values' — the PHP twin's
	 */
	spendRegex(bytes, linear, extra = false, work = 0) {
		const root = this.root ?? this;
		if (root.#uploadRead) {
			return false;
		}
		const spent = root.#regexSpent;
		const kind = (extra ? ['extraLinear', 'extraWhole'] : ['linear', 'whole'])[linear ? 0 : 1];
		if (bytes > (linear ? REGEX_LINEAR_BUDGET : REGEX_WHOLE_BUDGET) - spent[kind]) {
			return false;
		}
		spent[kind] += bytes;
		spent.work += work;
		
		return true;
	}
	
	/**
	 * the weighted bytes a lean read may still spend (spendLean()): what its budget left and what REGEX_WORK_MAX left;
	 * `extra` the budget beyond the URI decoded whole; while an upload past its weight is read (readUpload()), what its
	 * pool left
	 */
	leanLeft(extra = false) {
		const root = this.root ?? this;
		if (root.#uploadRead) {
			return Math.max(0, root.uploadReadLeft());
		}
		const kind = extra ? 'extraLean' : 'lean';
		const left = REGEX_LEAN_BUDGET - root.#regexSpent[kind];
		
		return Math.max(0, Math.min(left, REGEX_WORK_MAX - root.#regexSpent.work));
	}
	
	/**
	 * whether a quantified regex may read a value of these weighted bytes (Kernel.leanWeighted(), widthWeighted()) whole
	 * above the floor, which are spent only then: against REGEX_LEAN_BUDGET, a spelling or path reading beyond the URI
	 * decoded whole (`extra`) against a budget of its own, and against what REGEX_WORK_MAX left. Every read is charged
	 * in full, so the budget bounds what every rule reads, however many read one body. While an upload past its weight
	 * is read (readUpload()), every charge is that read's pool's — the PHP twin's spendLinear()
	 */
	spendLean(bytes, extra = false) {
		const root = this.root ?? this;
		if (root.#uploadRead) {
			return root.#spendUploadRead(bytes);
		}
		const spent = root.#regexSpent;
		const kind = extra ? 'extraLean' : 'lean';
		if (bytes > REGEX_LEAN_BUDGET - spent[kind] || bytes > REGEX_WORK_MAX - spent.work) {
			return false;
		}
		spent[kind] += bytes;
		spent.work += bytes;
		
		return true;
	}
	
	/**
	 * spends what reads above the floor may still do (REGEX_WORK_MAX): a count that ran past it is not made again this
	 * request; while an upload past its weight is read (readUpload()), what its pool left
	 */
	spendLeanLeft() {
		const root = this.root ?? this;
		if (root.#uploadRead) {
			root.#uploadReadSpent = Math.max(root.#uploadReadSpent, UPLOAD_READ_BUDGET);
			return;
		}
		root.#regexSpent.work = Math.max(root.#regexSpent.work, REGEX_WORK_MAX);
	}
	
	/**
	 * the weighted bytes the reads by words' starts may still spend (spendWords()); while an upload past its weight is
	 * read (readUpload()), what its pool left — the PHP twin's wordsLeft()
	 */
	wordsLeft() {
		const root = this.root ?? this;
		
		return root.#uploadRead ? root.uploadReadLeft() : WORDS_BUDGET - root.#wordsSpent;
	}
	
	/**
	 * whether a read by a lean pattern's words' starts (Kernel's #wordsRead()) may spend these weighted bytes, spent only
	 * then, against WORDS_BUDGET, a pool no other read spends; while an upload past its weight is read, that read's pool
	 * (readUpload()). Every read is charged in full, as spendLean() charges it — the PHP twin's spendWords()
	 */
	spendWords(bytes) {
		const root = this.root ?? this;
		if (root.#uploadRead) {
			return root.#spendUploadRead(bytes);
		}
		if (bytes > WORDS_BUDGET - root.#wordsSpent) {
			return false;
		}
		root.#wordsSpent += bytes;
		
		return true;
	}
	
	/**
	 * the weighted bytes the reads by two words' places may still spend (spendGap()); while an upload past its weight is
	 * read (readUpload()), what its pool left — the PHP twin's gapLeft()
	 */
	gapLeft() {
		const root = this.root ?? this;
		
		return root.#uploadRead ? root.uploadReadLeft() : GAP_BUDGET - root.#gapSpent;
	}
	
	/**
	 * whether a read by two words' places (Kernel's #gapRead()) may spend these weighted bytes, spent only then, against
	 * GAP_BUDGET, a pool no other read spends, the reads by words' starts' pool neither; while an upload past its weight
	 * is read, that read's pool (readUpload()). Each read is charged in full, a subject's scans as often as a rule reads
	 * it, so the pool bounds what the request reads this way — the PHP twin's spendGap()
	 */
	spendGap(bytes) {
		const root = this.root ?? this;
		if (root.#uploadRead) {
			return root.#spendUploadRead(bytes);
		}
		if (bytes > GAP_BUDGET - root.#gapSpent) {
			return false;
		}
		root.#gapSpent += bytes;
		
		return true;
	}
	
	/**
	 * `read` run as a read of an upload past what its test's weight reads (Kernel.contents()): every charge it makes to
	 * the lean budget, the words' pool or the gap's (spendLean(), spendWords(), spendGap()) is UPLOAD_READ_BUDGET's, and a
	 * whole read or one through the linear engine (spendRegex()) is refused, so no other read spends what it spends — the
	 * PHP twin's readUpload()
	 */
	readUpload(read) {
		const root = this.root ?? this;
		const was = root.#uploadRead;
		root.#uploadRead = true;
		try {
			return read();
		} finally {
			root.#uploadRead = was;
		}
	}
	
	/**
	 * whether a read of an upload past its weight runs (readUpload()): the lean budget and both pools are its one pool
	 * then — the PHP twin's readsUpload()
	 */
	readsUpload() {
		return (this.root ?? this).#uploadRead;
	}
	
	/** the weighted bytes the reads of an upload past its weight may still spend (readUpload()) — the PHP twin's uploadReadLeft() */
	uploadReadLeft() {
		return UPLOAD_READ_BUDGET - (this.root ?? this).#uploadReadSpent;
	}
	
	/** spends the pool of the reads of an upload past its weight, each read in full */
	#spendUploadRead(bytes) {
		if (bytes > UPLOAD_READ_BUDGET - this.#uploadReadSpent) {
			return false;
		}
		this.#uploadReadSpent += bytes;
		
		return true;
	}
	
	/** what was computed once for this request under a key: what judge() read, tally() reads again for free */
	kept(key, compute) {
		if (this.#kept.has(key) === false) {
			this.#kept.set(key, compute());
		}
		
		return this.#kept.get(key);
	}
	
	/** the same, shared with the request this one derives from (its batch, the request it copies): a value decoded once whichever reads it */
	keptShared(key, compute) {
		return (this.root ?? this).kept(key, compute);
	}
	
	/** whether keptShared() holds a value under a key, never computing one */
	hasShared(key) {
		return (this.root ?? this).#kept.has(key);
	}
	
	/**
	 * The method the app runs the request as: the one sent (`method`) unless a platform module names another (its
	 * appMethod() — WordPress's REST override), upper-cased; what the `method` target reads. Asked once per request; a
	 * copy read with other modules asks its own
	 */
	appMethod() {
		return this.kept('appMethod', () => {
			for (const platform of this.platforms) {
				const named = platform.appMethod(this);
				if (typeof named === 'string' && named !== '') {
					return named.toUpperCase();
				}
			}
			
			return this.method.toUpperCase();
		});
	}
	
	/**
	 * Every method the app may run the request as, upper-cased: appMethod()'s, and those a platform module names beside
	 * it where the server decides which runs (its optional appMethods() — WordPress's override on a script that may run
	 * itself or reach index.php); what the `method` target reads, each value for itself
	 */
	appMethods() {
		return this.kept('appMethods', () => {
			const methods = [this.appMethod()];
			for (const platform of this.platforms) {
				const named = typeof platform.appMethods === 'function' ? platform.appMethods(this) : [];
				for (const one of Array.isArray(named) ? named : []) {
					if (typeof one === 'string' && one !== '') {
						methods.push(one.toUpperCase());
					}
				}
			}
			
			return [...new Set(methods)];
		});
	}
	
	/** the script the server says runs, in the path's spelling; '' where the host does not say, as for every Node host */
	serverScript() {
		return this.#serverScript;
	}
	
	/** the request URI as the host handed it, never decoded, as bytes — the PHP twin's sentUri() */
	sentUri() {
		return this.#sentUri;
	}
	
	/** host()'s answer, read once a request */
	#host = null;
	
	/** the host the request named (its Host header) as Kernel.offsite reads one: '' when it named none */
	host() {
		// a sub-request runs on the site its batch reached
		if (this.outer !== null) {
			return this.outer.host();
		}
		// folded once a request (hostOf()), however many values an offsite test reads
		this.#host ??= Facts.hostOf(String(this.headers.host ?? ''));
		
		return this.#host;
	}
	
	/**
	 * the bytes trimmed around a host (hostOf()): the blanks PHP's trim() and JavaScript's both take. A NUL, a form feed
	 * and a no-break space stay part of the host, which then is no host of the site's: each is trimmed by one of the two
	 * languages alone
	 */
	static HOST_BLANKS = ' \t\n\r\x0B';
	
	/**
	 * a host and port as a host: the port gone (an IPv6 address keeps its brackets), ASCII lower case, no trailing dot.
	 * HOST_BLANKS alone are trimmed around it, the same bytes in both kernels
	 */
	static hostOf(hostPort) {
		const text = String(hostPort);
		let from = 0;
		let to = text.length;
		while (from < to && Facts.HOST_BLANKS.includes(text[from])) {
			from++;
		}
		while (to > from && Facts.HOST_BLANKS.includes(text[to - 1])) {
			to--;
		}
		let host = text.slice(from, to);
		// the port: digits alone after the last `:`
		const colon = host.lastIndexOf(':');
		if (colon !== -1 && /^[0-9]*$/.test(host.slice(colon + 1))) {
			host = host.slice(0, colon);
		}
		// the trailing dots by a scan from the end, never an end-anchored replace over an inner run of them
		let end = host.length;
		while (end > 0 && host.charCodeAt(end - 1) === 0x2E) {
			end--;
		}
		
		return asciiLower(host.slice(0, end));
	}
	
	/**
	 * a host's name, as a report names one (reportedHost()): labels between single dots, each beginning and ending with
	 * a letter or a digit, `_` and `-` inside — nothing a row's reader could take for more than a name (no blank,
	 * slash, `@`, comma or quote)
	 */
	static HOST_NAME = /^[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)*$/;
	
	/** the bytes of the longest name a report names a host by: the length a DNS name ends at */
	static HOST_NAME_MAX = 253;
	
	/**
	 * The host a report names its request by: host(), and for a request without a Host header the `:authority` an
	 * HTTP/2 client sends in its place, read the same way (hostOf()); '' unless that is a host's name (HOST_NAME,
	 * HOST_NAME_MAX) or an IPv6 address in its brackets. The visitor wrote it: it names the report's row, and this
	 * kernel judges, lists and counts nothing by it (a rule reads host()). Node alone: a PHP sender names the
	 * request's host itself
	 */
	reportedHost() {
		let host = this.host();
		if (host === '') {
			// of the request the client sent: a sub-request carries headers of its own
			host = Facts.hostOf(String(this.sent().headers[':authority'] ?? ''));
		}
		if (host.startsWith('[')) {
			// an address between its brackets, and no zone behind it
			const address = host.slice(1, -1);
			
			return host.endsWith(']') && isIPv6(address) && address.includes('%') === false ? host : '';
		}
		
		return host.length <= Facts.HOST_NAME_MAX && Facts.HOST_NAME.test(host) ? host : '';
	}
	
	/**
	 * Whether the signed-in user has a capability; null when the host cannot say. STAFF is the host's `staff` and never
	 * its `can`: a host that tells none would answer for a word it does not know, and say no for its administrators
	 */
	can(capability) {
		if (capability === Facts.STAFF) {
			return this.staff;
		}
		
		return this.#answer(`can:${capability}`, this.#can, capability);
	}
	
	/**
	 * A host's answer, asked once per request and question: only a boolean is one — a Promise, a throw none. A
	 * promise's rejection is taken: one nobody takes would end the process
	 */
	#answer(question, host, ...args) {
		if (this.#answers.has(question) === false) {
			let answer = null;
			try {
				answer = host === null ? null : host(...args);
				if (typeof answer?.then === 'function') {
					Promise.resolve(answer).catch(() => {});
				}
			} catch {
				answer = null;
			}
			this.#answers.set(question, typeof answer === 'boolean' ? answer : null);
		}
		
		return this.#answers.get(question);
	}
	
	/**
	 * An upload's contents, read whole and once: its bytes, or the length of one longer than `max`, read only when a
	 * test may read that much; null when the host cannot read it. A host's reader may hand more than it was asked for:
	 * the bytes are kept, and their length tells the caller
	 */
	fileContent(path, max = FILE_BUDGET) {
		const known = this.#fileContents.get(path);
		// not asked yet, or a length this test may read now: the bytes, the host's failure and a length still past stand
		if (this.#fileContents.has(path) === false || (typeof known === 'number' && known <= max)) {
			let bytes = null;
			try {
				const read = this.#fileReader === null ? null : this.#fileReader(path, max);
				// a Buffer or a Uint8Array is bytes already; a string is text, or bytes as latin1; a length is an upload left on disk
				bytes = read instanceof Uint8Array ? Buffer.from(read.buffer, read.byteOffset, read.byteLength).toString('latin1')
					: (typeof read === 'string' ? Facts.bytes(read) : (Number.isSafeInteger(read) && read >= 0 ? read : null));
			} catch {
				bytes = null;
			}
			this.#fileContents.set(path, bytes);
		}
		
		return this.#fileContents.get(path);
	}
	
	/**
	 * An upload's first `bytes`, asked of the host's reader as its head: all of an upload no longer, the first
	 * `bytes` of a longer one; null where the reader reads no head — one that takes no third argument answers a longer
	 * upload's length — or cannot read it. An upload read whole already answers from its bytes; a head is never kept
	 * — the PHP twin's fileHead()
	 */
	fileHead(path, bytes) {
		const known = this.#fileContents.get(path);
		if (typeof known === 'string') {
			return known.slice(0, bytes);
		}
		try {
			const read = this.#fileReader === null ? null : this.#fileReader(path, bytes, true);
			if (read instanceof Uint8Array) {
				return Buffer.from(read.buffer, read.byteOffset, Math.min(read.byteLength, bytes)).toString('latin1');
			}
			
			return typeof read === 'string' ? Facts.bytes(read).slice(0, bytes) : null;
		} catch {
			return null;
		}
	}
	
	/** the reader a copy of this request reads its uploads by: this one's, its heads too (fileHead()) */
	#handedReader() {
		return (path, max, head = false) => (head === true ? this.fileHead(path, max) : this.fileContent(path, max));
	}
	
	/** whether the host's HTML filter would change a value; null when the host cannot say */
	htmlUnsafe(value) {
		return this.#answer(`kses:${value}`, this.#kses, value);
	}
	
	/** whether a nonce is valid for an action; null when the host cannot say */
	nonceValid(action, value) {
		// the action's length keeps `a` + `b:c` apart from `a:b` + `c`
		return this.#answer(`nonce:${action.length}:${action}:${value}`, this.#nonce, action, value);
	}
	
	/**
	 * The request's address as a rule and a rate key read it: a bare v4 or v6
	 * address (the `::ffff:` form a dual-stack socket reports unwrapped to its
	 * v4 address), else '' — so an ip rule simply does not match and a rate
	 * rule keyed by ip skips the request. Whatever an adapter was handed — a
	 * header's claim, a port, a list — never becomes a counter's name
	 */
	static address(value) {
		const text = String(value ?? '').trim();
		const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(text);
		const address = mapped ? mapped[1] : text;
		
		return isIP(address) === 0 ? '' : address;
	}
	
	/** a value as the byte string a rule reads — a string that is already bytes (latin1) stays as it is */
	static bytes(value) {
		const text = String(value ?? '');
		
		// a char above U+00FF means text, not bytes: encode it as UTF-8
		return /[^\u0000-ÿ]/.test(text) ? toBytes(text) : text;
	}
	
	/**
	 * A request URI's raw query as nginx hands it to PHP and node's URL parsers read it: from a `?` before any `#` to the
	 * next `#`; '' for none — the PHP twin's rawQuery()
	 */
	static rawQuery(raw) {
		const at = raw.search(/[?#]/);
		
		return at !== -1 && raw[at] === '?' ? raw.slice(at + 1).split('#')[0] : '';
	}
	
	/**
	 * URL-decoding, once, byte by byte — `%2e%2e/` reads as `../`, `%252e` as `%2e`, a stray `%` stays: one pass over
	 * the bytes with a table of hex digits, no call per escape, so 8 MiB of `%41` costs what PHP's rawurldecode() does
	 * in kind. A text that is no byte string is decoded an escape at a time, as a pass over bytes would cut it
	 */
	static decodeOnce(bytes) {
		const text = String(bytes);
		// the first escape, found natively: a text with none is handed back without a copy; indexOf() first, as a regex's
		// search costs eight times that over a long text
		let first = text.indexOf('%');
		if (first !== -1 && ((HEX_DIGITS[text.charCodeAt(first + 1)] ?? -1) === -1 || (HEX_DIGITS[text.charCodeAt(first + 2)] ?? -1) === -1)) {
			first = text.search(/%[0-9A-Fa-f]{2}/);
		}
		if (first === -1) {
			return text;
		}
		if (pastLatin1(text)) {
			return text.replace(/%([0-9A-Fa-f]{2})/g, (_, hex) => String.fromCharCode(Number.parseInt(hex, 16)));
		}
		const source = Buffer.from(text, 'latin1');
		// written in place: a decoded escape is shorter than the escape, so the write never passes the read
		let written = first;
		for (let at = first; at < source.length; at++) {
			const byte = source[at];
			if (byte === 0x25 && at + 2 < source.length) {
				const high = HEX_DIGITS[source[at + 1]];
				const low = HEX_DIGITS[source[at + 2]];
				if (high !== -1 && low !== -1) {
					source[written++] = (high << 4) | low;
					at += 2;
					continue;
				}
			}
			source[written++] = byte;
		}
		
		return source.toString('latin1', 0, written);
	}
	
	/**
	 * A request URI as the server reads it, byte by byte: the query starts at
	 * the first raw `?`; the path is decoded once, but an encoded `?` (`%3F`,
	 * `%3f`) stays `%3F` and an encoded `#` stays `%23` — a character of its
	 * segment, around which the server resolves the dot segments, never the
	 * query's start nor the path's end (path() ends it at a raw `#`); the
	 * query is decoded once. What follows a raw `#` stays for the rules that
	 * read the URI. An absolute-form target (`http://host/path`,
	 * `http:/path`), which node:http hands on as req.url, is read as its
	 * origin form (originForm()). The PHP twin's Facts::decodeUri(), byte
	 * for byte
	 */
	static decodeUri(bytes) {
		const raw = Facts.originForm(bytes);
		const at = raw.indexOf('?');
		// escaped once more, an encoded `?` or `#` decodes back to `%3F` or `%23`
		const path = Facts.decodeOnce((at === -1 ? raw : raw.slice(0, at)).replace(/%3F/gi, '%253F').replace(/%23/g, '%2523'));
		
		return at === -1 ? path : `${path}?${Facts.decodeOnce(raw.slice(at + 1))}`;
	}
	
	/**
	 * A raw request target as its origin form, as Apache maps an absolute
	 * form: `http://host/path` and `http:/path` lose the scheme and the
	 * authority, an empty path is `/`; any other target as it is. The PHP
	 * twin's Facts::originForm(), byte for byte
	 */
	static originForm(bytes) {
		const raw = String(bytes);
		// a scheme then `/` is no origin form, which starts with `/` itself
		const scheme = /^[A-Za-z][A-Za-z0-9+.-]*:(?=\/)/.exec(raw);
		if (scheme === null) {
			return raw;
		}
		let rest = raw.slice(scheme[0].length);
		// `//` opens the authority, which runs to the next `/`, `?` or `#`
		if (rest.startsWith('//')) {
			const end = rest.slice(2).search(/[/?#]/);
			rest = end === -1 ? '' : rest.slice(2 + end);
		}
		
		return rest.startsWith('/') ? rest : `/${rest}`;
	}
	
	/**
	 * What the body IS to a rule: a form's parsed fields as `name=value`
	 * lines (nested as a[b]=value); anything else the raw body, capped at
	 * RAW_CAP, the bytes the kernel keeps of it, and decoded once: a body
	 * rule past the cap holds unread (bodyWasCapped()). Lazy: nothing is
	 * touched until a body rule asks
	 *
	 * @param {string} contentType
	 * @param {object|null} parsed the body the framework parsed (koa-body, express.urlencoded / json)
	 * @param {(() => string|Buffer|null)|null} raw the unparsed body, when the framework kept it
	 */
	static bodyReader(contentType, parsed, raw, most = RAW_CAP) {
		// a form the framework parsed is its fields; one it left empty is read off the raw body where the host kept it, as
		// a spelling PHP keeps the input for (mediaType()) may hold what the app parses itself
		if (formType(contentType) && parsed && typeof parsed === 'object' && (raw === null || Object.keys(parsed).length > 0)) {
			// the framework's text, as its UTF-8 bytes whatever it holds: `é` alone is two bytes, as beside a `ā`
			return () => [toBytes(Facts.flatten(parsed)), false];
		}
		if (raw === null && (parsed === null || parsed === undefined)) {
			return null;
		}
		
		// the cap is the lower of `most` and the one the body is read with (limits())
		return (limit = most) => {
			const cap = Math.min(most, limit);
			let body = raw ? raw() : null;
			// in a charset other than UTF-8 or ASCII the bytes kept are not the text the app reads (body-parser decodes a JSON
			// body in any utf-* and a text one in any charset): the body the framework parsed is read, else the bytes decoded
			// by that charset; a raw body the framework left as bytes (express.raw()) is what the app reads
			if (body !== null && body !== undefined && PLAIN_CHARSETS.includes(charsetOf(contentType)) === false && (parsed instanceof Uint8Array) === false) {
				const parsedOne = typeof parsed === 'string' || (parsed !== null && typeof parsed === 'object' && Object.keys(parsed).length > 0);
				body = parsedOne ? null : (body instanceof Uint8Array ? decodedAs(body, contentType) : body);
			}
			if (body === null || body === undefined) {
				// the framework kept only what it parsed: a text or raw body (express.text(), express.raw()) is the body as sent, a
				// parsed document's JSON the closest the kernel can read
				body = typeof parsed === 'string' || parsed instanceof Uint8Array ? parsed : Facts.jsonText(parsed, cap);
			}
			// bytes as sent stay so; a string is the framework's text, its UTF-8 bytes as PHP reads the body
			const bytes = body instanceof Uint8Array ? Buffer.from(body.buffer, body.byteOffset, body.byteLength).toString('latin1') : toBytes(body);
			const capped = bytes.length > cap;
			
			return [Facts.decodeOnce(capped ? bytes.slice(0, cap) : bytes), capped];
		};
	}
	
	/**
	 * A parsed document as JSON.stringify() writes it, no further than a character past `cap`: a document nested
	 * deeper than the call stack (20000 brackets parse, and its JSON.stringify() throws) is written without recursion,
	 * so a body rule still reads what sits beside the nesting; a cycle stops at the cap
	 */
	static jsonText(value, cap = RAW_CAP) {
		try {
			return JSON.stringify(value) ?? '';
		} catch {
			// written below, a step at a time
		}
		let text = '';
		// what is still to write, the next last: a value, or text written as it is
		const stack = [[value, false]];
		while (stack.length > 0 && text.length <= cap) {
			const [item, written] = stack.pop();
			if (written) {
				text += item;
				continue;
			}
			if (item === null || typeof item !== 'object' || typeof item.toJSON === 'function') {
				// a scalar, as JSON.stringify() writes it; a list's undefined or function is null there, a BigInt its digits
				text += typeof item === 'bigint' ? String(item) : (JSON.stringify(item) ?? 'null');
				continue;
			}
			const list = Array.isArray(item);
			// an object's undefined, function and symbol members are left out, as JSON.stringify() leaves them
			const members = list ? item.map((child) => [null, child])
				: Object.keys(item).map((key) => [key, item[key]]).filter(([, child]) => ['undefined', 'function', 'symbol'].includes(typeof child) === false);
			stack.push([list ? ']' : '}', true]);
			for (let at = members.length - 1; at >= 0; at--) {
				const [key, child] = members[at];
				stack.push([child, false]);
				stack.push([(at > 0 ? ',' : '') + (list ? '' : `${JSON.stringify(key)}:`), true]);
			}
			stack.push([list ? '[' : '{', true]);
		}
		
		return text;
	}
	
	/**
	 * the parsed fields as `name=value` lines, nested arrays and objects as `a[b]=value`, in key order — walked without
	 * recursion, as a framework's parse may nest deeper than the call stack goes, and an object met again is not
	 * walked again; `line` writes each (formPairs() writes pairs)
	 */
	static flatten(fields, prefix = '', line = (key, value) => `${key}=${typeof value === 'string' ? value : JSON.stringify(value)}\n`) {
		let lines = '';
		const seen = new WeakSet();
		// each level's entries, the next one to read, and the name they hang under
		const stack = [[Object.entries(fields ?? {}), 0, prefix]];
		while (stack.length > 0) {
			const level = stack[stack.length - 1];
			const [entries, at, base] = level;
			if (at === entries.length) {
				stack.pop();
				continue;
			}
			level[1]++;
			const [name, value] = entries[at];
			const key = base === '' ? String(name) : `${base}[${name}]`;
			if (value !== null && typeof value === 'object') {
				if (seen.has(value) === false) {
					seen.add(value);
					stack.push([Object.entries(value), 0, key]);
				}
				continue;
			}
			lines += line(key, value);
		}
		
		return lines;
	}
	
	/** the body as a rule reads it, read once; null when the request has none the kernel can read */
	body() {
		if (this.#bodyRead === false) {
			this.#bodyRead = true;
			if (this.#bodyReader) {
				try {
					[this.#body, this.#bodyCapped] = this.#bodyReader(this.limits().raw_cap);
				} catch {
					// a reader that throws read nothing of a body that is there: unread, as a body past the cap is, never "no body"
					[this.#body, this.#bodyCapped] = ['', true];
				}
			}
		}
		
		return this.#body;
	}
	
	bodyWasCapped() {
		return this.#bodyCapped;
	}
	
	/**
	 * The body's size in bytes, which a report on what was not read whole names (Kernel's #reportOne()): the bytes of a
	 * body read whole as sent (bodyRaw(), read by a rule and not past RAW_CAP), else the Content-Length the request
	 * declares — a body past the cap, a form the framework parsed, a body no rule read; null where neither is known. At
	 * most BODY_BYTES_MAX. As the PHP twin's
	 */
	bodyBytes() {
		const whole = this.#bodyRead
			&& this.#bodyCapped === false
			&& this.bodyRaw();
		// the bytes the host kept as sent, which the body was read from
		const raw = whole ? this.raw() : null;
		if (raw !== null) {
			return Math.min(raw.length, Facts.BODY_BYTES_MAX);
		}
		const declared = this.headers['content-length'];
		// digits alone are a size
		const valid = typeof declared === 'string' && /^[0-9]+$/.test(declared);
		
		return valid ? Math.min(Number(declared), Facts.BODY_BYTES_MAX) : null;
	}
	
	/** whether the body a rule reads is the body as sent (JSON, XML, any type but a form's), whose floor is BODY_CAP (Kernel's #matched()) */
	bodyRaw() {
		return formType(this.headers['content-type'] ?? '') === false;
	}
	
	/**
	 * The path alone, as a server maps it to a file (normalPath()) — what a
	 * `path` condition and a report line read; the query may carry what the
	 * body may not
	 */
	path() {
		// read once per request: every path condition of every rule reads it, and a long URI costs its length each time
		// a raw `?` or `#` ends it, as node's URL parsers end it: decodeUri() keeps an encoded one as `%3F` or `%23`, a character of its segment
		return this.kept('path', () => Facts.normalPath(this.uri.split(/[?#]/)[0]));
	}
	
	/**
	 * Every path a server may run for this request: path(), and where a raw
	 * `#` stands before the query, the path read with it as a character up
	 * to the first raw `?` — LiteSpeed's reading, under which
	 * /wp-login.php#/../xmlrpc.php runs xmlrpc.php — and Apache's, which
	 * resolves the path before it decodes it (pathResolvedFirst()); what a
	 * `path` condition reads, path() first — the PHP twin's paths()
	 */
	paths() {
		// a copy of what is kept: a caller may change the list it is handed
		// the first `?` of the URI as read is the raw one: decodeUri() keeps an encoded one as `%3F`
		return [...this.kept('paths', () => [...new Set([this.path(), Facts.normalPath(this.uri.split('?')[0]), this.pathResolvedFirst()])])];
	}
	
	/**
	 * The path as Apache maps it: the dot segments resolved and slash runs merged on the path as sent, only its
	 * unreserved characters (RFC 3986) decoded, so an encoded `/` is still a character of its segment; then decoded
	 * once as decodeUri() decodes a path. Apache runs xmlrpc.php for /a.php/x%2Fy/../../xmlrpc.php, which a server
	 * that decodes first reads as /a.php/xmlrpc.php — the PHP twin's pathResolvedFirst(), which every Node Facts has
	 * the URI as sent for
	 */
	pathResolvedFirst() {
		return this.kept('pathResolvedFirst', () => {
			const raw = Facts.originForm(this.#sentUri);
			// the path ends at the raw `?`; Apache refuses a raw `#`
			const path = raw.split(/[?#]/)[0]
				// letters, digits, `-`, `.`, `_` and `~`: Apache decodes these alone before it resolves the dot segments
				.replace(/%(?:2[DEde]|3[0-9]|4[1-9A-Fa-f]|5[0-9Aa]|5[Ff]|6[1-9A-Fa-f]|7[0-9Aa]|7[Ee])/g, (escaped) => Facts.decodeOnce(escaped));
			
			// escaped once more, an encoded `?` or `#` decodes back to `%3F` or `%23`, as decodeUri() keeps it
			return Facts.decodeOnce(Facts.normalPath(path).replace(/%3F/gi, '%253F').replace(/%23/g, '%2523'));
		});
	}
	
	/** whether a raw `#` stands in the path, before the query: an honest client never sends one, and servers read it apart */
	hashInPath() {
		return this.uri.split('?')[0].includes('#');
	}
	
	/**
	 * The URI decoded whole, an encoded `?` or `#` in the path a `?` or `#` too — as an app that decodes the request URI
	 * reads it, and as PHP hands an app PATH_INFO — what a payload rule reads beside the URI as read: the URI as the host
	 * handed it decoded once, scheme, authority and all — the PHP twin's wholeUri() where it has the URI as sent, which
	 * every Node Facts has
	 */
	wholeUri() {
		return Facts.decodeOnce(this.#sentUri);
	}
	
	/**
	 * The path in wholeUri()'s spelling, as a payload test on the path reads it beside paths(): cut at its first `?`, as
	 * a reader that decodes the request URI before cutting it finds the path, with that path's script, and up to the raw
	 * `?` (PHP's PATH_INFO holds what follows the script there: the origin form's path decoded once), each as normalPath()
	 * maps it — the PHP twin's wholePaths()
	 */
	wholePaths() {
		return [...this.kept('wholePaths', () => {
			const info = Facts.decodeOnce(Facts.originForm(this.#sentUri).split('?')[0]);
			
			return [...new Set([...this.cutPaths(), Facts.normalPath(info)])];
		})];
	}
	
	/**
	 * The path as a reader that decodes the request URI whole before it cuts it finds it — cut at its first `?`, as
	 * normalPath() maps it — and its script: wholePaths()' first readings, which a regex test reads within the request's
	 * own budget (spendRegex()) — the PHP twin's cutPaths()
	 */
	cutPaths() {
		return [...this.kept('cutPaths', () => {
			const cut = Facts.normalPath(Facts.decodeOnce(this.#sentUri).split('?')[0]);
			
			return [...new Set([cut, Facts.scriptOf(cut)])];
		})];
	}
	
	/**
	 * The script a PHP server runs for this path: the path cut after its
	 * first `.php` segment — /wp-admin/admin-ajax.php/x runs admin-ajax.php
	 * with /x as PATH_INFO behind a host in front of PHP — the path itself
	 * when it names none
	 */
	scriptPath() {
		return Facts.scriptOf(this.path());
	}
	
	/** a path's script as scriptPath() cuts it: up to its first `.php` segment that a path follows, else the path */
	static scriptOf(path) {
		// PCRE's `.`, as the PHP twin reads it: any byte but a newline, a CR too
		const match = /^[^\n]*?\.php(?=\/)/i.exec(path);
		
		return match === null ? path : match[0];
	}
	
	/**
	 * A path as a server maps it to a resource: a run of slashes as one, the
	 * dot segments resolved (RFC 3986 §5.2.4) — Apache and nginx serve
	 * /wp-admin//admin-ajax.php, /wp-admin/./admin-ajax.php and
	 * /wp-admin/../wp-admin/admin-ajax.php all as /wp-admin/admin-ajax.php,
	 * so a rule naming that path must read every one of them so. A `..` never
	 * climbs above the root; a trailing dot segment leaves a directory —
	 * the PHP twin's normalPath(), step for step
	 */
	static normalPath(path) {
		const segments = String(path).replace(/\/{2,}/g, '/').split('/');
		const last = segments.length - 1;
		const kept = [];
		segments.forEach((segment, index) => {
			if (segment === '.' || segment === '..') {
				// the leading '' is the root: a `..` stops there
				if (segment === '..' && kept.length > 1) {
					kept.pop();
				}
				if (index === last) {
					kept.push('');
				}
				
				return;
			}
			kept.push(segment);
		});
		const normal = kept.join('/');
		
		return normal === '' ? '/' : normal;
	}
	
	/**
	 * The paths a router or a Windows host runs for a path, the path first: without its trailing slash (Express,
	 * koa-router and WordPress's REST server route `/x/` as `/x`), and as Windows maps it — `\` a `/`, each segment's
	 * trailing dots, spaces and `::$DATA` gone, so /wp-admin\admin-ajax.php. runs admin-ajax.php there — itself
	 * without its trailing slash too. On another host such a spelling is a 404, which a rule may refuse — the PHP
	 * twin's routedPaths()
	 */
	static routedPaths(path) {
		const windows = Facts.normalPath(path.replaceAll('\\', '/').split('/').map((segment) => Facts.#windowsSegment(segment)).join('/'));
		
		return [...new Set([path, Facts.untrailed(path), windows, Facts.untrailed(windows)])];
	}
	
	/** a path without its trailing slashes, by a scan from the end; the root stays the root */
	static untrailed(path) {
		let end = path.length;
		while (end > 1 && path.charCodeAt(end - 1) === 0x2F) {
			end--;
		}
		
		return path.slice(0, end);
	}
	
	/** a path segment as Windows names the file: `::$DATA`, the stream of the file's own contents, then trailing dots and spaces gone; a dot segment stays */
	static #windowsSegment(segment) {
		if (segment === '.' || segment === '..') {
			return segment;
		}
		const named = asciiLower(segment).endsWith('::$data') ? segment.slice(0, -'::$data'.length) : segment;
		// by a scan from the end, never an end-anchored replace over an inner run of them
		let end = named.length;
		while (end > 0 && (named.charCodeAt(end - 1) === 0x2E || named.charCodeAt(end - 1) === 0x20)) {
			end--;
		}
		
		return named.slice(0, end);
	}
	
	/** a decoded URI with every `+` of its query read as a space, as PHP parses the query into $_GET */
	static querySpaced(uri) {
		const at = uri.indexOf('?');
		
		return at === -1 ? uri : uri.slice(0, at + 1) + uri.slice(at + 1).replaceAll('+', ' ');
	}
	
	/** the subject a field reads — null when this request has none */
	field(field) {
		switch (field) {
			case 'uri': return this.uri;
			case 'ua': return this.ua;
			// no address, no subject: an ip rule of any op passes the request by
			case 'ip': return this.ip === '' ? null : this.ip;
			case 'body': return this.body();
			default: return null;
		}
	}
	
	/** a field's subject with its ASCII letters folded — once per field and request, whatever the number of ci rules reading it */
	lowered(field) {
		if (this.#lowered.has(field) === false) {
			const subject = this.field(field);
			this.#lowered.set(field, subject === null || subject === undefined ? null : asciiLower(subject));
		}
		
		return this.#lowered.get(field);
	}
}

/** the three switches, read from the host's config on every request — never cached in the ruleset */
export class Consent {
	constructor({detect = false, enforce = false, kill = false} = {}) {
		this.detect = detect === true;
		this.enforce = enforce === true;
		this.kill = kill === true;
	}
	
	active() {
		return this.kill === false && this.detect;
	}
	
	blocks() {
		return this.active() && this.enforce;
	}
}

/** pass | observe | block — and why; status() says what the adapter answers */
export class Verdict {
	static PASS = 'pass';
	static OBSERVE = 'observe';
	static BLOCK = 'block';
	static KIND_OBSERVE = 'shield_observe';
	static KIND_BLOCK = 'shield_block';
	static KIND_RATE = 'shield_rate';
	// a blocking vpatch held as an observe: the host could not answer its who or its nonce
	static REASON_UNANSWERED = 'unanswered';
	/**
	 * a verdict decided on what the kernel did not read whole — a JSON body the host did not hand over, a decode step's
	 * values past DECODED_BUDGET, a batch past the count it reads, a value a regex read only in part, an upload past
	 * FILE_BUDGET. A blocking rule refuses it on the handler a vpatch pins and where Kernel.REFUSE_UNREAD names the
	 * place: a padded exploit, or an honest heavy save, which codesafe must not read as an exploit (the report says
	 * so); elsewhere it only observes it (Kernel's #decide()). Nothing it matched is shown
	 */
	static REASON_UNREAD = 'unread';
	/**
	 * the tag of a report a kernel sends past its ceiling: it judged on rules it last pulled at the report's
	 * `pulled_at`, which codesafe can neither lift nor change while the site does not reach it
	 */
	static TAG_STALE = 'stale';
	/** the tag beside `unread` of a report whose request ran past its work count (WORK_BUDGET) */
	static TAG_WORK = 'work';
	/**
	 * a machine's block a signed-in user confirmed stepping back on this site (Kernel's stepBack()): the rule only
	 * observes here from then on; the report of the step back says it, with the tag of the same name
	 */
	static REASON_STEPPED = 'stepped';
	/** the tag of the report a step back sends, the one row that proves who stepped it back */
	static TAG_STEPPED = 'stepped';
	/** a machine's block that held only on the sign-in form's own fields, on a request that signs in: observed */
	static REASON_SIGN_IN = 'sign_in';
	/** the reason of a refusal codesafe answered a held request with (Kernel's hold()): no rule stands behind it */
	static REASON_HOLD = 'hold';
	
	/**
	 * `also`: the other rules the request matched in observe, in the order judged, an observed listed address last;
	 * `rated`: whether the rate rules were judged for this request, and so counted it
	 */
	constructor(outcome, rule = null, matched = '', reason = '', count = 0, retryAfter = 0, also = [], rated = false) {
		this.outcome = outcome;
		this.rule = rule;
		this.matched = matched;
		this.reason = reason;
		this.count = count;
		this.retryAfter = retryAfter;
		this.also = also;
		this.rated = rated;
	}
	
	static pass(reason) {
		return new Verdict(Verdict.PASS, null, '', reason);
	}
	
	/** this verdict with the other observations of its request beside it */
	with(also, rated) {
		return new Verdict(this.outcome, this.rule, this.matched, this.reason, this.count, this.retryAfter, also, rated);
	}
	
	isPass() {
		return this.outcome === Verdict.PASS;
	}
	
	isBlock() {
		return this.outcome === Verdict.BLOCK;
	}
	
	isRate() {
		return this.rule !== null && Ruleset.isRate(this.rule);
	}
	
	kind() {
		if (this.isRate()) {
			return Verdict.KIND_RATE;
		}
		
		return this.outcome === Verdict.BLOCK ? Verdict.KIND_BLOCK : Verdict.KIND_OBSERVE;
	}
	
	/** 403 for a match block, 429 (with Retry-After) for a rate block, 200 = carry on */
	status() {
		if (this.isBlock() === false) {
			return 200;
		}
		
		return this.isRate() ? 429 : 403;
	}
}

/**
 * The regex gate: a rule's pattern held to the dialect before the kernel keeps
 * the rule. codesafe gates every rule before its door serves it
 * (Codesafe\Shield\Dialect); the kernel gates it again, so a pattern that
 * backtracks catastrophically never reaches V8, which has no backtracking limit,
 * whatever a door served — an outdated instance, a compromised one, or one with
 * a hole in its gate. The PHP twin's RegexGate, check for check, in the same
 * order and the same words (the corpus in shield-dialect.json pins both); the
 * compile check asks V8, the engine this kernel runs. A byte set is a BigInt
 * here, one bit per byte, where the PHP twin holds 256 bytes of "\0" or "\1"
 */
export class RegexGate {
	/** the dialect a refusal names */
	static NAME = DIALECT;
	/** a value past this is a payload, not a rule */
	static VALUE_MAX = VALUE_MAX;
	/**
	 * Unbounded quantifiers (`*`, `+`, `{n,}`) one regex may carry. Each one
	 * beside another that can match the same text multiplies the work a
	 * backtracking engine does on a near-miss: `.*.*.*.*.*.*.*.*z` is O(n^8).
	 * Two keep the shapes the catalog uses (`\bon\w+\s*=`) at O(n^2) at worst
	 */
	static UNBOUNDED_MAX = 2;
	/**
	 * A count `{n,m}` (lazy or not) with m at least this many is unbounded to
	 * the gate, in the UNBOUNDED_MAX count and in the overlap check alike:
	 * `\w{0,300}\w{0,300}\w{0,300}x` backtracks as badly. An exact `{n}` has no
	 * choice to backtrack over and is never unbounded here, whatever its n;
	 * cost() weighs both by what they read: `\w{1,8}\w{0,500}x` and
	 * `\w{1,8}\w{500}x` read 4000 ways a start
	 */
	static LARGE_COUNT = 16;
	/**
	 * The most choices a run of overlapping items may multiply to, an
	 * alternation's branches and an unbounded item's LARGE_COUNT among them:
	 * `\w+(?:a|b)(?:a|b)(?:a|b)(?:a|b)` (256) passes, `\w{1,8}` three times
	 * over (512) does not
	 */
	static BOUNDED_CHOICES_MAX = 256;
	/**
	 * The most choices the counts in an overlapping run may multiply to on
	 * their own — a small count's m-n+1, an optional item or group 2, an
	 * alternation's branches and an unbounded item none: a near-miss tries
	 * every split of the run at every byte, so `\w{1,4}\w{1,4}` (16) costs
	 * 18 ms a MiB under PCRE's JIT, `\w{1,15}\w{1,15}` (225) 220 ms and V8
	 * the same. A large count is RUN_COST_MAX's to weigh
	 */
	static COUNT_CHOICES_MAX = 16;
	/**
	 * The most one start of a pattern may cost (cost()): a near-miss pays it
	 * at every byte. At 1024, the weights calibrated on each engine timed
	 * alone, a MiB costs V8 3.6 s and PCRE's JIT about 0.47 s (up to 0.8 s
	 * in a worker where the compiled code lands badly), PCRE's
	 * interpreter 21 ms over its 2 KiB read; the live rules reach 716 (rule
	 * 109, its `=src=` prefix credited). 512 would refuse two of them
	 */
	static RUN_COST_MAX = 1024;
	/** the longest group name PCRE compiles before 10.44 (MAX_NAME_SIZE): the PHP twin's gate refuses a longer one too */
	static GROUP_NAME_MAX = 32;
	/** the largest count PCRE compiles (`{65535}`); V8 takes any */
	static COUNT_MAX = 65535;
	/** the most byte sets needs() names, each a scan of the subject at worst */
	static NEEDS_MAX = 3;
	
	/** the most bytes firstBytes() names: three letters in both cases, as a handler pattern's `on…=`, `formaction` and `javascript:` start */
	static FIRST_BYTES_MAX = 6;
	/** the most bytes a set needs() names holds: a letter in both cases, or two of them */
	static NEEDS_BYTES_MAX = 4;
	/** the longest run literals() names: a tag, a function's name, a handler attribute */
	static LITERAL_MAX = 32;
	/** the most words literals() names, each a search of the subject at worst */
	static LITERALS_MAX = 4;
	/** the most spellings a run of literals() crosses before it ends: an alternation's words and the bytes either side of them */
	static WORDS_MAX = 16;
/** the deepest PCRE nests groups (PCRE2's parens_nest_limit); V8 nests deeper */
	static NESTING_MAX = 250;
	/**
	 * What an unbounded quantifier (`*`, `+`, `{n,}`) weighs in the gate's
	 * cost: four ways may share its run (`\w+\d{0,3}=`), five may not
	 * (`\w{1,5}\w+x`). The byte budgets weigh it RUN_COST_MAX, as it reads
	 * the rest of the subject
	 */
	static UNBOUNDED_REACH = 256;
	/**
	 * What a count right behind a separator its set cannot match multiplies
	 * its run by, whatever the count: the separator fixes where it starts,
	 * so `[\w.]{0,200}\.\w{1,8}x` costs about four times `[\w.]{0,200}`
	 * (3.6 under PCRE's JIT, the worst measured), not eight
	 */
	static SEPARATED_WAYS = 4;
	/**
	 * The most atoms the body of a repeated group (`(…){n}`, `{n,m}`, `*`, `+`) may hold: each repetition reads them
	 * all again, so the body multiplies what one start reads. The live rules repeat three (`(\.\.[/\\]){3}`), the
	 * drafts none
	 */
	static REPEATED_GROUP_ATOMS_MAX = 4;
	
	/**
	 * What one unit of a count's reach weighs in cost(), in eighths: a multiple of the unit, a count over a shorthand,
	 * `.` or a negated byte whose backtrack compares one byte or nothing it holds (`\w{0,1023}x`, `[^/]{0,1023}=`; per
	 * unit and MiB of a near-miss PCRE's JIT 0.45 ms, V8 3.5, the interpreter 11.7). Each is the slowest engine's
	 * multiple behind seven count sets at 255 and 1023, every engine timed alone — PCRE's JIT throughout: V8 stays under
	 * 2.3, the interpreter under 7
	 */
	static #WEIGHTS = {
		unit: 8,
		// the count's set is a class of two or more members (`[a-z]`, `[\w.]`): 1.1-1.6
		class: 14,
		// a repeated group (`(?:\w)*`): the interpreter 1.3-1.7 a count's time
		repeat: 14,
		// a lazy count: 1.5-2.7, whatever it tests
		lazy: 23,
		// each step of the backtrack tests `$`: 1.0-3.0
		end: 25,
		// a class, a shorthand or a negated byte it holds (`[xy]`, `\d`, `[^a]`): 2.1-3.6; behind a count, a byte it holds
		// with more of the pattern behind, which each step passes where a near-miss repeats it: 2.5-3.4 a way, whatever the
		// row's length (`a#`, `ax`, `aax`, `abcx`), so shared over the compares the row counts
		test: 28,
		// `\b`: 4.9-6.1
		boundary: 52,
		// an optional byte, then what follows it (`x?=`, `-?x`): 2.7-3.6, half of it the row's second way
		optional: 20,
		// a count it holds, exact or not (`x{2}`, `[a-z]{1,2}`): 2.3-3.5 a way it makes
		count: 32,
		// an alternation of 2, 4, 8 branches: 3.3-4.6, 4.3-5.2, 6.8-8.9, so 4 and 0.75 a way into it
		group: 32,
		way: 6,
	};
	
	/**
	 * What one start of a branch anchored at `^` is spread over in cost(): a kernel runs a rule's regex once from the
	 * subject's start, without the `m` flag (compiled()), so the branch starts there alone. Its unbounded
	 * quantifiers read this many bytes, and its cost grows with them at most once over (two multiplied pass
	 * #COST_SATURATION), so a longer subject costs no more a byte
	 */
	static #ANCHORED_BYTES = 1024;
	
	/**
	 * The most atoms and texts of a branch's literal prefix #period() reads: the first atoms of a prefix are one too, and
	 * no period passes the shortest text. The live rules open with up to 10 texts (`=["']?(?:href|src|action|extsrc|asyncsrc)=`)
	 */
	static #PREFIX_ATOMS_MAX = 16;
	
	static #PREFIX_TEXTS_MAX = 16;
	
	/** a class of one member, `^` captured: its byte, or every byte but it */
	static #ONE_MEMBER = /\[(\^?)(?:\\x[0-9a-fA-F]{2}|\\[^dDwWsS]|[^\\\]])\]/y;
	
	/** where a cost stops growing: far past RUN_COST_MAX, and an integer in both twins */
	static #COST_SATURATION = 1048576;
	
	/**
	 * The steps one walk of a pattern may take, the overlap walk and each cost() alike (#step()): an item, a branch, a
	 * pair of branches or texts compared, an item a count's backtrack is tested against. Past them the gate refuses the
	 * pattern and a kernel weighs it as the costliest — the PHP twin's STEPS_MAX
	 */
	static STEPS_MAX = 40000;
	/** what a branch weighs in steps: its first bytes added up, its exit merged */
	static #STEP_BRANCH = 32;
	/** what an item of a sequence weighs in steps: its runs carried on, its row read */
	static #STEP_ITEM = 16;
	/** the steps left to the walk under way, null while none runs */
	static #stepsLeft = null;
	/** thrown past STEPS_MAX, caught where the walk began */
	static #OUT_OF_STEPS = new RangeError('the gate walk ran past its steps');
	/**
	 * The gate's work one pull may do, in steps (refusal()): a pattern's bytes at #STEP_BYTE each, its overlap walk, and
	 * its cost walk three times over. Past it the pull's other patterns are refused and their rules left out
	 * (Ruleset.kept()) — the PHP twin's PULL_STEPS_MAX, charged alike, so both keep the same rules: at most about 0.5 s
	 * here and 2 s in PHP, where 125 live-style patterns charge some 130,000
	 */
	static PULL_STEPS_MAX = 4000000;
	/** what a pattern's byte weighs in a pull's steps: its parse, and the checks that read it once */
	static #STEP_BYTE = 16;
	/** the steps left to the pull under way, null while none runs (pulling()) */
	static #pullLeft = null;
	/** the steps the last overlap walk took, and the cost walks since refusal() began */
	static #overlapSteps = 0;
	static #costSteps = 0;
	/** refusal()'s verdicts by case and pattern, each with the steps its first ask charged and whether the floor keeps it ([verdict, steps, floor], floorOnly()), at most #REFUSALS_KEPT */
	static #refusals = new Map();
	/** the patterns the pull under way charged (pulling()): true where the pattern fit its budget */
	static #charged = new Map();
	static #REFUSALS_KEPT = 4096;
	/** parsed patterns by case and pattern (#tree()), at most #TREES_KEPT: the walks of one pattern share one parse */
	static #trees = new Map();
	static #TREES_KEPT = 4;
	
	/**
	 * a POSIX class's opening, or a `[` that PCRE reads as one (`[=a=]`, `[.a.]`, `[:a:]`, inside a class or not), which
	 * it refuses to compile and JavaScript takes as plain members: read where the classes still stand, as it is a class's own spelling
	 */
	static #POSIX_CLASS = /\[\[:|\[([:.=])[^\]]*?\1\]/;
	
	/** a character class, read as one atom by the construct checks: `[*+]` and `[(?]` are sets of characters, no quantifier and no group */
	static #CLASS_ATOM = /\[\^?\]?[^\]]*\]/g;
	
	/**
	 * What the gate refuses, in this order — on the pattern with every escaped
	 * pair replaced by a plain atom, so `\(?=` (a literal) is not read as a
	 * lookahead and `\s*` keeps its quantifier on something, and every
	 * class one atom more (#CLASS_ATOM), the POSIX class aside
	 */
	static #CONSTRUCTS = [
		[/\(\?[=!]/, 'lookahead'],
		[/\(\?<[=!]/, 'lookbehind'],
		[/\(\?>/, 'atomic group'],
		[/\(\?[imsxUXJn^-]+[:)]/, 'inline flag'],
		[/\(\?P[<=>]/, 'Python-style named group'],
		[/\(\?'/, 'quoted named group'],
		[/\(\?\|/, 'branch reset'],
		[/\(\?[R0-9&+-]/, 'recursion or subroutine call'],
		[/\(\?\(/, 'conditional'],
		[/\(\?#/, 'comment'],
		[/\(\*/, 'verb'],
		[RegexGate.#POSIX_CLASS, 'POSIX class'],
		[/[*+?}]\+/, 'possessive quantifier'],
	];
	
	/**
	 * What the gate refuses among the escapes, in this order — on the pattern
	 * with its escaped backslashes removed, so `\\A` (a backslash then an A)
	 * passes. `\g` and `\k` go whole: any spelling PCRE takes is a
	 * backreference (`\g-1` too), and to V8 a plain letter. A third member,
	 * true, marks one a kernel reads past at the floor (floorOnly()): both
	 * engines compile it
	 */
	static #ESCAPES = [
		// both engines read `\0` and the digits after it as one octal byte, the walk NUL and digits: `\w+\061+!` hides `\w+1+!`
		[/\\0[0-9]/, 'an octal escape (`\\0` and a digit)', true],
		[/\\[1-9]/, 'backreference'],
		[/\\[gk]/, 'backreference'],
		[/\\[AzZGKhHRXCNaeEQpPo]/, 'PCRE-only escape'],
		[/\\[uU]/, 'JavaScript-only escape'],
		[/\\x\{/, 'PCRE-only \\x{…} escape'],
		// PCRE reads `\x` before fewer than two hex digits as a byte, V8 as the letter x
		[/\\x(?![0-9a-fA-F]{2})/, '\\x without two hex digits'],
		[/\\x[89a-fA-F][0-9a-fA-F]/, 'non-ASCII byte escape'],
		[/\\[vV]/, '\\v or \\V escape (a class in PCRE, one byte or a letter in JavaScript)'],
		[/\\c/, 'control escape'],
		// PCRE refuses to compile a letter it gives no meaning to, which JavaScript reads as the letter
		[/\\(?![bBdDfnrsStwWx])[A-Za-z]/, 'an unknown letter escape (`\\y`, `\\i`, `\\F`)'],
		// inside a class PCRE refuses `\B`, which JavaScript reads as the letter
		[/(?<!\\)\[(?:\\[^B]|[^\\\]])*\\B/, '`\\B` inside a class'],
		// the kernel writes `\S` as a negated class of six bytes (Kernel.pcreSpaces()), which no class can hold
		[/(?<!\\)\[(?:\\[^S]|[^\\\]])*\\S/, '`\\S` inside a class', true],
	];
	
	/** every byte, as a set */
	static #ALL = (1n << 256n) - 1n;
	
	/**
	 * The gate over one pattern: the RE2-safe subset, nothing that backtracks
	 * catastrophically, it compiles in V8 and the overlap walk reads it whole.
	 * Null when good, else the reason. `ci` folds the letters as the rule does.
	 * Worked out once per pattern and case (#REFUSALS_KEPT); inside a pull
	 * (pulling()) each distinct pattern is charged to the pull's budget once,
	 * at the steps its first ask took whether or not an earlier pull asked it,
	 * so both kernels keep the same rules however long their process lives.
	 * A pattern past the budget, and every one after it, is refused for the
	 * rest of the pull, a verdict never kept
	 */
	static refusal(value, ci = true) {
		// a value that is no string is no pattern, refused as an empty one
		const pattern = typeof value === 'string' ? value : '';
		const name = (ci !== false ? 'i:' : ':') + pattern;
		const charge = RegexGate.#pullLeft !== null && RegexGate.#charged.has(name) === false;
		if ((charge && RegexGate.#pullLeft <= 0) || RegexGate.#charged.get(name) === false) {
			return RegexGate.#pullReason();
		}
		let known = RegexGate.#refusals.get(name);
		if (known === undefined) {
			[RegexGate.#overlapSteps, RegexGate.#costSteps] = [0, 0];
			const refusal = RegexGate.#refusalOf(pattern, ci !== false);
			const walked = RegexGate.#overlapSteps;
			RegexGate.#overlapSteps = 0;
			// a refused pattern asked again without the checks the floor reads past, its walks charged too
			const floor = refusal !== null && RegexGate.#refusalOf(pattern, ci !== false, true) === null;
			if (RegexGate.#refusals.size >= RegexGate.#REFUSALS_KEPT) {
				RegexGate.#refusals.clear();
			}
			// the cost walk three times: the gate's own, and the two a kernel weighs the pattern by (Kernel.#weighs()); bytes as PHP's strlen() counts them
			known = [refusal, Buffer.byteLength(pattern, 'utf8') * RegexGate.#STEP_BYTE + walked + RegexGate.#overlapSteps + 3 * RegexGate.#costSteps, floor];
			RegexGate.#refusals.set(name, known);
		}
		if (charge) {
			RegexGate.#pullLeft -= known[1];
			RegexGate.#charged.set(name, RegexGate.#pullLeft >= 0);
			if (RegexGate.#pullLeft < 0) {
				return RegexGate.#pullReason();
			}
		}
		
		return known[0];
	}
	
	/**
	 * Whether the gate refuses a pattern only for a check a kernel reads past at the floor: an octal escape or `\S`
	 * inside a class (#ESCAPES), a group name past GROUP_NAME_MAX, a branch that matches nothing inside a repeated or
	 * optional group, a repetition without its bound (loops()). They keep the twins alike and PCRE's JIT on its early
	 * exit; what a pattern costs a run is bounded by the checks it passed and by the floor's reads. Such a rule is kept
	 * and read at the floor (Kernel.#weighs()), compiled as the floor compiles it (compiled()). Never a pattern V8
	 * does not compile, nor one past the pull's budget or past STEPS_MAX — the PHP twin's floorOnly()
	 */
	static floorOnly(value, ci = true) {
		const refusal = RegexGate.refusal(value, ci);
		const pattern = typeof value === 'string' ? value : '';
		
		return refusal !== null && refusal !== RegexGate.#pullReason() && RegexGate.#refusals.get((ci !== false ? 'i:' : ':') + pattern)?.[2] === true;
	}
	
	/** runs `gate` — a ruleset's patterns asked one after another — with PULL_STEPS_MAX steps for all of them (refusal()), each distinct pattern charged once */
	static pulling(gate) {
		[RegexGate.#pullLeft, RegexGate.#charged] = [RegexGate.PULL_STEPS_MAX, new Map()];
		try {
			return gate();
		} finally {
			// a pattern past this pull's budget is refused by this pull only
			[RegexGate.#pullLeft, RegexGate.#charged] = [null, new Map()];
		}
	}
	
	/** why a pattern past the pull's budget is refused */
	static #pullReason() {
		return `the ruleset's patterns take the gate past ${RegexGate.PULL_STEPS_MAX} steps in one pull — this one and those after it are left out until the ruleset holds fewer or simpler patterns`;
	}
	
	/** why a pattern whose walk ran past STEPS_MAX is refused */
	static #stepsReason() {
		return `the gate cannot weigh the pattern within ${RegexGate.STEPS_MAX} steps: many branches that start alike (\`q?r?aa|q?r?ab|…\`) are compared pair by pair — split it into several rules, or give the branches a common prefix`;
	}
	
	/**
	 * A pattern's parse once per case and pattern, kept for the walks that follow it: null for the empty pattern or one
	 * the parser cannot follow to its end
	 */
	static #tree(value, ci) {
		const name = (ci ? 'i:' : ':') + value;
		if (RegexGate.#trees.has(name) === false) {
			if (RegexGate.#trees.size >= RegexGate.#TREES_KEPT) {
				RegexGate.#trees.clear();
			}
			const cursor = {at: 0};
			const tree = value === '' ? null : RegexGate.#parseAlternation(value, cursor, ci);
			RegexGate.#trees.set(name, tree === null || cursor.at !== value.length ? null : tree);
		}
		
		return RegexGate.#trees.get(name);
	}
	
	/** `count` steps of the walk under way, none while no walk runs: past STEPS_MAX the walk stops */
	static #step(count = 1) {
		if (RegexGate.#stepsLeft !== null) {
			RegexGate.#stepsLeft -= count;
			if (RegexGate.#stepsLeft < 0) {
				throw RegexGate.#OUT_OF_STEPS;
			}
		}
	}
	
	/** the items after `index` in `sequence`, then `after`: what a count's backtrack tests (#weight()), a step for every four */
	static #follows(sequence, index, after) {
		const follows = [...sequence.slice(index + 1), ...after];
		// a copy of each, a quarter of what an item weighs to the walk
		RegexGate.#step(Math.floor((follows.length + 3) / 4));
		
		return follows;
	}
	
	/** refusal() of a pattern not asked before; `floor`, without the checks a kernel reads past at the floor (floorOnly()) */
	static #refusalOf(pattern, folds, floor = false) {
		if (pattern === '' || Buffer.byteLength(pattern, 'utf8') > RegexGate.VALUE_MAX) {
			return pattern === '' ? 'the pattern is empty' : 'the pattern is longer than ' + RegexGate.VALUE_MAX + ' bytes';
		}
		// ASCII from here on: an index into the string is an index into its bytes
		if (RegexGate.isAscii(pattern) === false) {
			return 'the pattern is not ASCII';
		}
		// every escaped pair as a plain atom: `\(` opens no group, `\*` is no quantifier
		const bare = pattern.replace(/\\[\s\S]/g, 'a');
		// and every class one more: `[*+]` holds no possessive quantifier, `[(?=]` no lookahead
		const atoms = bare.replace(RegexGate.#CLASS_ATOM, 'a');
		for (const [construct, reason] of RegexGate.#CONSTRUCTS) {
			if (construct.test(construct === RegexGate.#POSIX_CLASS ? bare : atoms)) {
				return reason + ' is not in the ' + RegexGate.NAME + ' dialect';
			}
		}
		// escaped backslashes dropped, left to right: `\\A` is a backslash and an A, not `\A`
		const escapes = pattern.replaceAll('\\\\', '');
		for (const [escape, reason, floors] of RegexGate.#ESCAPES) {
			if ((floor === false || floors !== true) && escape.test(escapes)) {
				return reason + ' is not in the ' + RegexGate.NAME + ' dialect';
			}
		}
		if (RegexGate.#hasRepeatedName(bare)) {
			return 'a group name used twice compiles in JavaScript and not in PCRE — name each group once';
		}
		if (floor === false && RegexGate.#hasLongName(bare)) {
			return `a group name longer than ${RegexGate.GROUP_NAME_MAX} characters compiles in JavaScript and not in PCRE before 10.44 — shorten it`;
		}
		if (RegexGate.#hasBracketLedClass(bare)) {
			return 'a class that opens with `]` (`[]a]`, `[^]a]`) is a literal `]` to PCRE and an empty or any-byte class to JavaScript — write `\\]`';
		}
		if (RegexGate.#hasShorthandRange(pattern)) {
			return 'a class range from a shorthand (`[\\w-z]`) does not compile in PCRE and is three members to JavaScript — escape the `-` (`[\\w\\-z]`)';
		}
		if (RegexGate.#hasLooseCount(bare)) {
			return 'a count only PCRE reads as one (`{,n}`, a blank inside the braces) is text to JavaScript — write `{0,n}`';
		}
		if (RegexGate.#hasNestedQuantifier(bare)) {
			return 'a nested quantifier is valid RE2 and catastrophic in a backtracking engine';
		}
		if (RegexGate.#hasQuantifiedAlternation(bare)) {
			return 'an alternation inside a repeated group (`(a|aa)+`) is valid RE2 and catastrophic in a backtracking engine — repeat a class instead';
		}
		if (RegexGate.#unboundedQuantifiers(bare) > RegexGate.UNBOUNDED_MAX) {
			return 'more than ' + RegexGate.UNBOUNDED_MAX + ' unbounded quantifiers (`* + {n,}`, and a `{n,m}` with m of ' + RegexGate.LARGE_COUNT
				+ ' or more) backtrack polynomially in a backtracking engine';
		}
		if (RegexGate.#hasHugeCount(bare)) {
			return `a count above ${RegexGate.COUNT_MAX} compiles in JavaScript and not in PCRE — bound it lower`;
		}
		if (RegexGate.#nesting(bare) > RegexGate.NESTING_MAX) {
			return `groups nested deeper than ${RegexGate.NESTING_MAX} compile in JavaScript and not in PCRE — nest fewer`;
		}
		const shape = RegexGate.#shape(pattern, folds);
		if (shape !== null) {
			return shape;
		}
		// on the value itself: the parser reads each escape as its byte set; null when it cannot read the pattern
		const overlapping = RegexGate.#hasOverlappingQuantifiers(pattern, folds);
		// unread by the walk, compiled or not, one reason in both twins: a group one engine alone knows, or one V8 reads apart
		if (overlapping === null) {
			return 'the pattern does not compile, or holds a construct the gate cannot read: neither is in the ' + RegexGate.NAME + ' dialect — a group opens with `(`, `(?:` or `(?<name>`';
		}
		if (floor === false && RegexGate.#hasEmptyBranchRepeated(pattern, folds)) {
			return 'a branch that matches nothing inside a repeated or optional group (`(?:|x)?`) is taken by PCRE and skipped by JavaScript — drop the branch '
				+ 'and make the group optional (`(?:x)?`)';
		}
		if (overlapping === 'steps') {
			return RegexGate.#stepsReason();
		}
		if (overlapping === 'overlap') {
			return 'quantifiers that can match the same character back to back (`.*.*`, `\\w+\\w+`, a run of `\\w{1,8}` past ' + RegexGate.BOUNDED_CHOICES_MAX
				+ ' choices) backtrack polynomially in a backtracking engine — make their sets disjoint or bound them';
		}
		if (overlapping === 'counts') {
			return 'counts that can match the same character back to back (`\\w{1,8}\\w{1,8}`, three `\\w{1,4}`) multiply past ' + RegexGate.COUNT_CHOICES_MAX
				+ ' choices, every one of them tried at every byte of a near-miss — fewer choices, or sets that do not overlap';
		}
		if (RegexGate.#behindVarying(pattern, folds)) {
			return 'an unbounded quantifier behind or inside a group of varying count (`(?:a)?\\w+`, `(?:\\w+=)?`) is quadratic under PCRE\'s JIT — anchor the '
				+ 'pattern with `^`, give the group one count, or bound the quantifier';
		}
		// readable by now: a cost of null is a walk past STEPS_MAX
		const cost = RegexGate.cost(pattern, folds);
		if (cost === null) {
			return RegexGate.#stepsReason();
		}
		if (cost > RegexGate.RUN_COST_MAX) {
			return 'one start can read more than ' + RegexGate.RUN_COST_MAX + ' bytes of work: a count beside another that can match the same character multiplies '
				+ '(`\\w{1,8}\\w{0,200}`, `\\w+\\w{16}`), and one over a class or before `\\b`, `$` or an alternation weighs more — shorten a count, put a '
				+ 'character between them the next one cannot match, or open the pattern with fixed text (`src=`) or `^`';
		}
		// what PCRE's JIT runs without its early exit is cut to its first KiB by the PHP twin: refused, so every twin reads a value whole
		if (floor === false && RegexGate.loops(pattern, folds)) {
			return 'a group repeated without a bound (`(?:ab)+`) or a count of two or more without a max (`a{2,}`) runs without PCRE\'s early exit, so a long value is never read whole — bound it (`(?:ab){1,15}`, `a{2,64}`)';
		}
		// compiled as the kernel compiles a rule, at the floor as the floor does, into the cache the kernel then runs it from: a
		// throw is a pattern V8 refuses
		try {
			compiled(pattern, folds, floor);
		} catch {
			return 'the pattern does not compile';
		}
		
		return null;
	}
	
	/** printable ASCII and the tab — no other control byte, nothing past 0x7E */
	static isAscii(value) {
		return /^[\x20-\x7e\t]*$/.test(value);
	}
	
	/** a sticky pattern's match starting exactly at `at` (PCRE's \G at an offset); null when there is none */
	static #matchAt(sticky, subject, at) {
		sticky.lastIndex = at;
		
		return sticky.exec(subject);
	}
	
	/**
	 * A quantified group whose body carries a quantifier of its own — on the
	 * pattern with escapes removed and character classes skipped. `(a+)+`,
	 * `(\w*)*`, `(?:x{0,5})+`, `(a?)+` are all refused: RE2 runs them in
	 * linear time, PCRE and V8 may not
	 */
	static #hasNestedQuantifier(bare) {
		const stack = [];
		for (let i = 0; i < bare.length; i++) {
			const char = bare[i];
			// a class is a literal set: skip to its close
			if (char === '[') {
				i = RegexGate.#classEnd(bare, i);
				continue;
			}
			if (char === '(') {
				stack.push(false);
				// the `?` of `(?:` and `(?<name>` is syntax, not a quantifier
				if ((bare[i + 1] ?? '') === '?') {
					i++;
				}
				continue;
			}
			if (char === ')') {
				// the group closes: quantified itself while carrying a quantifier is the nesting
				const quantifiedInside = stack.pop() ?? false;
				const next = bare[i + 1] ?? '';
				if (quantifiedInside && (next === '*' || next === '+' || next === '{')) {
					return true;
				}
				// either way the enclosing group now carries a quantifier
				if (stack.length > 0 && (quantifiedInside || next === '*' || next === '+' || next === '{' || next === '?')) {
					stack[stack.length - 1] = true;
				}
				continue;
			}
			if ((char === '*' || char === '+' || char === '?' || char === '{') && stack.length > 0) {
				stack[stack.length - 1] = true;
			}
		}
		
		return false;
	}
	
	/**
	 * A group holding an alternation — at its own depth or in a group inside
	 * it — repeated by `*`, `+` or `{…}`: `(a|aa)+$`, `((a|b)c)+`. Branches that
	 * can match the same text give a backtracking engine two ways through every
	 * repetition, 2^n on a near-miss; the harmless `(?:a|b)+` goes too, which is
	 * `[ab]+`. `?` stays allowed: one optional group cannot multiply, and a run
	 * of them is the overlap walk's (counted()). Escapes removed, classes skipped:
	 * a `|` inside `[…]` is a literal
	 */
	static #hasQuantifiedAlternation(bare) {
		const stack = [];
		for (let i = 0; i < bare.length; i++) {
			const char = bare[i];
			if (char === '[') {
				i = RegexGate.#classEnd(bare, i);
				continue;
			}
			if (char === '(') {
				stack.push(false);
				continue;
			}
			if (char === '|' && stack.length > 0) {
				stack[stack.length - 1] = true;
				continue;
			}
			if (char === ')') {
				// a group holding an alternation trips when repeated, else passes it up to the group around it
				const alternates = stack.pop() ?? false;
				const next = bare[i + 1] ?? '';
				if (alternates && (next === '*' || next === '+' || next === '{')) {
					return true;
				}
				if (alternates && stack.length > 0) {
					stack[stack.length - 1] = true;
				}
			}
		}
		
		return false;
	}
	
	/**
	 * How many `*`, `+`, `{n,}` and large counts (`{n,m}` with m at least
	 * LARGE_COUNT) the pattern carries — escapes removed, classes skipped. A
	 * lazy `*?` is one quantifier; a small count or a `{` that opens no count
	 * is not counted
	 */
	static #unboundedQuantifiers(bare) {
		let count = 0;
		for (let i = 0; i < bare.length; i++) {
			const char = bare[i];
			if (char === '[') {
				i = RegexGate.#classEnd(bare, i);
				continue;
			}
			if (char === '*' || char === '+') {
				count++;
				continue;
			}
			// `{n,}` or `{n,m}` with a large m; an exact `{n}` (no comma) never counts
			const braces = char === '{' ? RegexGate.#matchAt(/\{\d+(,(\d*))?\}/y, bare, i) : null;
			if (braces !== null && braces[1] !== undefined && RegexGate.#isUnboundedMax((braces[2] ?? '') === '' ? null : Number(braces[2]))) {
				count++;
			}
		}
		
		return count;
	}
	
	/**
	 * A `{…}` of digits, commas and blanks that PCRE reads as a count and V8
	 * as the text it is: `{,5}`, `{ 2}`, `{2, 5}` — escapes removed, classes
	 * skipped. The strict `{n}`, `{n,}` and `{n,m}` mean the same in both,
	 * braces without a digit (`{,}`) are text in both
	 */
	static #hasLooseCount(bare) {
		for (let i = 0; i < bare.length; i++) {
			if (bare[i] === '[') {
				i = RegexGate.#classEnd(bare, i);
				continue;
			}
			const braces = bare[i] === '{' ? RegexGate.#matchAt(/\{[\d, \t]*\}/y, bare, i) : null;
			if (braces !== null && /\d/.test(braces[0]) && /^\{\d+(,\d*)?\}$/.test(braces[0]) === false) {
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * Whether two groups carry one name: PCRE refuses to compile it, and V8
	 * takes it across alternatives (`(?<n>a)|(?<n>b)`)
	 */
	static #hasRepeatedName(bare) {
		const names = [...bare.matchAll(/\(\?<([A-Za-z_]\w*)>/g)].map((match) => match[1]);
		
		return new Set(names).size !== names.length;
	}
	
	/** whether a count's min or max runs past COUNT_MAX, which PCRE refuses to compile — escapes removed, classes skipped (the PHP twin's hasHugeCount()) */
	static #hasHugeCount(bare) {
		for (let i = 0; i < bare.length; i++) {
			if (bare[i] === '[') {
				i = RegexGate.#classEnd(bare, i);
				continue;
			}
			const count = bare[i] === '{' ? RegexGate.#matchAt(/\{(\d+)(?:,(\d*))?\}/y, bare, i) : null;
			if (count !== null && (RegexGate.#exceeds(count[1], RegexGate.COUNT_MAX) || RegexGate.#exceeds(count[2] ?? '', RegexGate.COUNT_MAX))) {
				return true;
			}
		}
		
		return false;
	}
	
	/** whether a run of digits names a number past `max`, read without overflow: '' is none */
	static #exceeds(digits, max) {
		const trimmed = digits.replace(/^0+/, '');
		const limit = String(max);
		
		return trimmed.length > limit.length || (trimmed.length === limit.length && trimmed > limit);
	}
	
	/** how deep the pattern's groups nest — escapes removed, classes skipped (the PHP twin's nesting()) */
	static #nesting(bare) {
		let depth = 0;
		let deepest = 0;
		for (let i = 0; i < bare.length; i++) {
			if (bare[i] === '[') {
				i = RegexGate.#classEnd(bare, i);
				continue;
			}
			if (bare[i] === '(') {
				depth++;
				deepest = Math.max(deepest, depth);
			} else if (bare[i] === ')') {
				depth = Math.max(0, depth - 1);
			}
		}
		
		return deepest;
	}
	
	/**
	 * Whether a repeated or optional group holds a branch that matches nothing (`(?:|x)?`, `(?:^|x)*`): PCRE takes it, as one
	 * pass of the group, while V8 skips a pass that matched nothing and tries the next branch — the same match found, its
	 * text apart. False where the walk cannot read the pattern (refused before this); the PHP twin's hasEmptyBranchRepeated()
	 */
	static #hasEmptyBranchRepeated(value, ci) {
		const branches = RegexGate.#tree(value, ci);
		if (branches === null) {
			return false;
		}
		const open = [branches];
		while (open.length > 0) {
			for (const sequence of open.pop()) {
				for (const item of sequence) {
					if (item.type !== 'group') {
						continue;
					}
					if ((item.min !== 1 || item.max !== 1) && RegexGate.#nullableOf(item.branches)) {
						return true;
					}
					open.push(item.branches);
				}
			}
		}
		
		return false;
	}
	
	/** whether a group's name runs past GROUP_NAME_MAX: PCRE before 10.44, which PHP 8.3 and older bundle, refuses to compile it — the PHP twin's hasLongName() */
	static #hasLongName(bare) {
		return new RegExp(String.raw`\(\?<[A-Za-z_]\w{${RegexGate.GROUP_NAME_MAX}}`).test(bare);
	}
	
	/**
	 * A class whose first member (after a `^`) is a bare `]`: `[]a]` is the
	 * class of `]` and `a` to PCRE, an empty class and the text `a]` to V8,
	 * and `[^]a]` any byte there — escapes removed, so `[\]a]` passes, and
	 * classes skipped, so the `[` of `[[]` opens nothing
	 */
	static #hasBracketLedClass(bare) {
		for (let i = 0; i < bare.length; i++) {
			if (bare[i] !== '[') {
				continue;
			}
			const first = (bare[i + 1] ?? '') === '^' ? i + 2 : i + 1;
			if ((bare[first] ?? '') === ']') {
				return true;
			}
			i = RegexGate.#classEnd(bare, i);
		}
		
		return false;
	}
	
	/** the index of the `]` closing the class opened at `i`, honouring a leading `]` or `^]` — the last index when it never closes */
	static #classEnd(bare, i) {
		const n = bare.length;
		let j = i + 1;
		if (j < n && bare[j] === '^') {
			j++;
		}
		if (j < n && bare[j] === ']') {
			j++;
		}
		while (j < n && bare[j] !== ']') {
			j++;
		}
		
		return j;
	}
	
	/**
	 * A class range with a shorthand (`\d \D \w \W \s \S`) at either end: `[\w-z]`, `[a-\d]` — PCRE refuses to compile
	 * it, V8 reads the shorthand, a `-` and the other end. On the value itself, an escape read whole; a `-` first or last
	 * in the class is a literal
	 */
	static #hasShorthandRange(value) {
		const n = value.length;
		for (let i = 0; i < n; i++) {
			if (value[i] === '\\') {
				i++;
				continue;
			}
			if (value[i] !== '[') {
				continue;
			}
			let j = i + 1;
			if ((value[j] ?? '') === '^') {
				j++;
			}
			// whether the member before is a shorthand; null where no member may start a range
			let previous = null;
			let first = true;
			while (j < n && (value[j] !== ']' || first)) {
				first = false;
				if (value[j] === '-' && previous !== null && (value[j + 1] ?? ']') !== ']') {
					if (previous || (value[j + 1] === '\\' && RegexGate.#isShorthand(value[j + 2] ?? ''))) {
						return true;
					}
					// past the range's other end, which starts no range itself
					j += value[j + 1] !== '\\' ? 2 : ((value[j + 2] ?? '') === 'x' ? 5 : 3);
					previous = null;
					continue;
				}
				if (value[j] === '\\') {
					previous = RegexGate.#isShorthand(value[j + 1] ?? '');
					j += (value[j + 1] ?? '') === 'x' ? 4 : 2;
					continue;
				}
				previous = false;
				j++;
			}
			i = j;
		}
		
		return false;
	}
	
	/** whether the letter after a backslash names a shorthand class */
	static #isShorthand(letter) {
		return letter !== '' && 'dDwWsS'.includes(letter);
	}
	
	/**
	 * The shapes the gate refuses on the parsed pattern, each with its reason: two branches of one alternation that
	 * read the same text, an empty group, a `{0}` count, a group that can match nothing yet is not optional itself, a
	 * group repeated a varying number of times up to LARGE_COUNT or more, a repeated group of more than
	 * REPEATED_GROUP_ATOMS_MAX atoms. Null when none is there, or when the parser cannot read the pattern (refusal()
	 * names that later)
	 */
	static #shape(value, ci) {
		const tree = RegexGate.#tree(value, ci);
		if (tree === null) {
			return null;
		}
		
		return RegexGate.#shapeOf(tree);
	}
	
	/**
	 * Whether a branch not anchored at the subject's start holds an unbounded quantifier behind a group of varying
	 * count (#varied()); one anchored is tried at one position only. False when the parser cannot read the pattern
	 */
	static #behindVarying(value, ci) {
		const tree = RegexGate.#tree(value, ci);
		
		return tree !== null
			&& tree.some((sequence) => (sequence[0]?.type === 'zero' && sequence[0].anchor === '^') === false && RegexGate.#varied(sequence, false)[0]);
	}
	
	/**
	 * Whether an unbounded quantifier (`*`, `+`, `{n,}`) follows a group whose count varies (`?`, `{1,2}`) in a
	 * sequence, or stands inside one, `varying` saying one stood before it already: PCRE's JIT gives up its early exit
	 * from a failed start past such a group, so the quantifier reads to the end of its run from every start
	 * (`(?:a)?\S+=` over 256 KiB of `a`: 15 s; `(?:[a-z]*?\t|\s)??\s` over 64 KiB 1 s). Also whether the sequence
	 * holds such a group, for what follows it
	 */
	static #varied(sequence, varying) {
		for (const item of sequence) {
			if (item.type === 'zero') {
				continue;
			}
			if (item.type === 'set') {
				if (varying && item.reach === null) {
					return [true, true];
				}
				continue;
			}
			let inside = false;
			for (const branch of item.branches) {
				const [found, holds] = RegexGate.#varied(branch, varying || item.min !== item.max);
				if (found) {
					return [true, true];
				}
				inside ||= holds;
			}
			varying = varying || inside || item.min !== item.max;
		}
		
		return [false, varying];
	}
	
	/** #shape() over a parsed alternation, the groups inside it included */
	static #shapeOf(branches) {
		if (RegexGate.#repeats(branches)) {
			return 'two branches that can read the same text (`(?:a|a)`, `(?:ab|a[bc])`) are tried at every way into them — drop the one the other covers';
		}
		for (const sequence of branches) {
			for (const item of sequence) {
				if (item.type === 'zero') {
					continue;
				}
				if (item.type === 'group' && item.branches.every((branch) => branch.length === 0)) {
					return 'an empty group (`()`, `(?:)`) matches nothing — drop it';
				}
				if (item.max === 0) {
					return 'a `{0}` count matches nothing — drop the item it counts';
				}
				if (item.type !== 'group') {
					continue;
				}
				// its skip is then plain to see: the cost model weighs every way past an optional item
				if (item.min > 0 && RegexGate.#matchesNothing(item.branches)) {
					return 'a group that can match nothing (`(a|)`, `(a?)`) must be optional itself — write `(a)?`';
				}
				if (item.reach !== null && item.reach >= RegexGate.LARGE_COUNT && item.min !== item.reach) {
					return 'a group repeated up to ' + RegexGate.LARGE_COUNT + ' times or more (`(?:ab){0,100}`) is tried again at every repetition by PCRE — repeat a class, or count to '
						+ (RegexGate.LARGE_COUNT - 1) + ' at most';
				}
				if ((item.max === null || item.max > 1) && RegexGate.#atomsOf(item.branches) > RegexGate.REPEATED_GROUP_ATOMS_MAX) {
					return 'a repeated group (`(…){n}`, `(…)+`) of more than ' + RegexGate.REPEATED_GROUP_ATOMS_MAX
						+ ' atoms reads them all again at every repetition — repeat a class, or write the atoms out';
				}
				const inner = RegexGate.#shapeOf(item.branches);
				if (inner !== null) {
					return inner;
				}
			}
		}
		
		return null;
	}
	
	/**
	 * Whether two branches of an alternation can read the same text (#texts()): each is a way into what follows, so
	 * `(?:,|,|,)` makes every way that reaches it three. Branches with a count or a group inside are left to the cost model
	 */
	static #repeats(branches) {
		const texts = branches.map((sequence) => RegexGate.#texts(sequence)).filter((text) => text !== null);
		
		return texts.some((text, i) => texts.slice(i + 1).some((other) => RegexGate.#alike(text, other)));
	}
	
	/**
	 * Whether a branch of a group matches the empty string with no anchor in it: every item optional, `\b` or a group
	 * that does. A branch holding `^` or `$` (`(?:^|/)`, `(?:[:/]|$)`) only matches where the subject starts or ends,
	 * which the drafts use and the cost model weighs
	 */
	static #matchesNothing(branches) {
		// an anchor, or an item that must read a byte, keeps the branch from matching nothing anywhere
		const holds = (item) => item.type === 'zero'
			? item.anchor !== ''
			: item.min > 0 && (item.type !== 'group' || RegexGate.#matchesNothing(item.branches) === false);
		
		return branches.some((sequence) => sequence.some(holds) === false);
	}
	
	/** the atoms of a group's widest branch: an item its count's own max, 1 when it has none or no count, a group inside its own widest branch, a zero-width item none */
	static #atomsOf(branches) {
		let widest = 0;
		for (const sequence of branches) {
			let atoms = 0;
			for (const item of sequence) {
				// a count past the saturation stops there, as in the PHP twin
				const count = Math.min(Math.max(1, item.reach ?? 1), RegexGate.#COST_SATURATION);
				const of = item.type === 'zero' ? 0 : item.type === 'group' ? RegexGate.#atomsOf(item.branches) * count : count;
				atoms = Math.min(atoms + of, RegexGate.#COST_SATURATION);
			}
			widest = Math.max(widest, atoms);
		}
		
		return widest;
	}
	
	/**
	 * Two unbounded quantifiers (`*`, `+`, `{n,}`, or a count of LARGE_COUNT
	 * and more) that can match the same byte back to back — adjacent
	 * (`\w+\w+`, `.*.*`), with only optional or zero-width parts between them
	 * (`\s*\/?\s*`, `\w+\b\w+`), or with a required part between them that the
	 * first can swallow too (`.*a.*`): each is a second way to split the same
	 * run, which an unanchored exec in V8 pays for cubically on a near-miss.
	 * Small counts chain the same way and multiply: the choices of the
	 * overlapping ones in a row may not pass BOUNDED_CHOICES_MAX, and the
	 * counts' own choices in such a run, an alternation's branches and an
	 * unbounded item aside, may not pass COUNT_CHOICES_MAX. One start's cost
	 * (cost()) is asked only where these found nothing, so each keeps its own
	 * reason.
	 *
	 * Conservative: a set the parser cannot read exactly is every byte, a
	 * repeated group is the union of everything inside it, `ci` folds the
	 * letters. A pattern the parser cannot follow at all answers null, never
	 * "no conflict": refusal() lets the compile check name a broken one and
	 * refuses one that compiles. '' is no conflict, else the first one met
	 * ('overlap', 'counts')
	 */
	static #hasOverlappingQuantifiers(value, ci) {
		const tree = RegexGate.#tree(value, ci);
		if (tree === null) {
			return null;
		}
		// the conflicts ask nothing of what an alternation fans out (#fanned()), only the cost does
		const seen = {conflict: '', cost: 1, total: 1, unbounded: RegexGate.UNBOUNDED_REACH, fanned: false};
		RegexGate.#stepsLeft = RegexGate.STEPS_MAX;
		try {
			RegexGate.#walkAlternation(tree, RegexGate.#emptyChain(), seen);
		} catch (error) {
			if (error !== RegexGate.#OUT_OF_STEPS) {
				throw error;
			}
			return 'steps';
		} finally {
			RegexGate.#overlapSteps = RegexGate.STEPS_MAX - RegexGate.#stepsLeft;
			RegexGate.#stepsLeft = null;
		}
		
		return seen.conflict;
	}
	
	/**
	 * What a near-miss costs a byte of the subject: the most one start of a pattern can be made to read, the runs it
	 * reads one after another added up (`\w{0,15}-` sixty times: 961). A run is items that can match the same byte (the
	 * overlap walk's run), and costs the product of what each reads — a count its max, one more when it may read nothing
	 * (`?` 2, `{0,200}` 201, `{1,8}` 8, an exact `{32}` 32), an unbounded one `unbounded`, a group run once its inside
	 * walked, a repeated group its count times its widest branch's atoms — times the row the run's ways read after it
	 * (#row()): its single atoms, and every optional byte or group they pass over. A count's reach is weighed
	 * (#weight()): a class reads slower than a shorthand, and each step of its backtrack tests what follows it. Past a
	 * byte the run cannot swallow only the ways that stood at one position go on (`\w{1,4}\w{1,4}-` leaves four); an
	 * optional count the run cannot swallow adds its ways for the way at the run's end, every way there comparing it
	 * (`a{0,15}b{0,15}…z{0,15}!` 5291). An alternation pays what every branch adds (#walkAlternation()), its ways out
	 * those of the branches that can match from one start (#fanned()). A count right behind a required, exactly counted
	 * byte set it cannot match (`\.`, `=`) takes its run times SEPARATED_WAYS, or its own reach where that is more.
	 * Conservative: two exact counts in a row multiply (`\w{40}\w{40}` 1600) though they only add.
	 *
	 * Two credits, both sound on a subject an attacker writes: a top-level branch anchored at `^` starts once
	 * (#ANCHORED_BYTES), so it costs its one start over a KiB; a branch that must open with a literal prefix (`src=`,
	 * `(?:href|src)=`) starts past it at most once every #period() bytes, every other start failing inside it, so it
	 * costs its start over the period plus the prefix's atoms (rule 109: 2818 a start, 716 a byte). The branches neither
	 * applies to are walked together and added. Null for a pattern the parser cannot follow
	 */
	static cost(value, ci = true, unbounded = RegexGate.UNBOUNDED_REACH) {
		const pattern = typeof value === 'string' ? value : '';
		const tree = RegexGate.#tree(pattern, ci !== false);
		if (tree === null) {
			return null;
		}
		const saturation = RegexGate.#COST_SATURATION;
		// one budget of steps for every walk below: past it the pattern is weighed as one the parser cannot follow
		RegexGate.#stepsLeft = RegexGate.STEPS_MAX;
		try {
			// the branches no credit applies to, walked as one alternation: what those that start on one byte add adds up
			const plain = [];
			let total = 0;
			for (const sequence of tree) {
				if (sequence[0]?.type === 'zero' && sequence[0].anchor === '^') {
					const anchored = RegexGate.#ANCHORED_BYTES;
					const cost = RegexGate.#walked([sequence], anchored);
					total += cost >= saturation ? saturation : Math.ceil(cost / anchored);
					continue;
				}
				// weighed as the budgets weigh it, an unbounded quantifier reads to the subject's end from every start past the prefix
				const [period, width] = unbounded >= RegexGate.RUN_COST_MAX && RegexGate.#holdsUnbounded(sequence) ? [1, 0] : RegexGate.#period(sequence);
				if (period > 1) {
					const cost = RegexGate.#walked([sequence], unbounded);
					total += cost >= saturation ? saturation : Math.min(cost, Math.ceil(cost / period) + width);
					continue;
				}
				plain.push(sequence);
			}
			
			return Math.min(total + (plain.length === 0 ? 0 : RegexGate.#walked(plain, unbounded)), saturation);
		} catch (error) {
			if (error !== RegexGate.#OUT_OF_STEPS) {
				throw error;
			}
			return null;
		} finally {
			RegexGate.#costSteps += RegexGate.STEPS_MAX - RegexGate.#stepsLeft;
			RegexGate.#stepsLeft = null;
		}
	}
	
	/** what one start of an alternation reads, the runs one after another added up, an unbounded quantifier weighing `unbounded` (cost()) */
	static #walked(branches, unbounded) {
		const seen = {conflict: '', cost: 1, total: 1, unbounded, fanned: true};
		RegexGate.#walkAlternation(branches, RegexGate.#emptyChain(), seen);
		
		return seen.total;
	}
	
	/**
	 * How far apart two starts of a branch that pass its required literal prefix must be, and the most atoms of it a
	 * start compares, as [period, width]. The prefix is the branch's opening atoms, a byte set each (`\b` reads none):
	 * one text per way an optional atom or a group of literal branches (#texts()) makes, cut at #PREFIX_ATOMS_MAX atoms
	 * and #PREFIX_TEXTS_MAX texts. Two starts d bytes apart both pass only where a text shifted by d agrees with one at
	 * every byte they share, `ci` folding the sets: `src=` never does (4), `aa` does at 1. [1, 0] for a branch that may
	 * open with no atom
	 */
	static #period(sequence) {
		let texts = [[]];
		for (const item of sequence) {
			if (item.type === 'zero') {
				// an anchor ends the prefix
				if (item.anchor !== '') {
					break;
				}
				continue;
			}
			let ways = null;
			if (item.type === 'set' && item.max === 1) {
				ways = item.min === 0 ? [[], [item.set]] : [[item.set]];
			} else if (item.type === 'group' && item.min === 1 && item.max === 1) {
				ways = RegexGate.#branchTexts(item.branches);
			}
			if (ways === null || texts.length * ways.length > RegexGate.#PREFIX_TEXTS_MAX) {
				break;
			}
			texts = texts.flatMap((text) => ways.map((way) => [...text, ...way].slice(0, RegexGate.#PREFIX_ATOMS_MAX)));
		}
		const lengths = texts.map((text) => text.length);
		let period = Math.min(...lengths);
		for (const text of texts) {
			for (const other of texts) {
				// the nearest `other` can start behind `text` with both passing; past `text`'s end it always can
				for (let shift = 1; shift < period && shift < text.length; shift++) {
					RegexGate.#step();
					if (RegexGate.#shifted(text, other, shift)) {
						period = shift;
						break;
					}
				}
			}
		}
		
		return period === 0 ? [1, 0] : [period, Math.max(...lengths)];
	}
	
	/** every text the branches of a group of literal branches can read (#texts()); null when one branch is no such branch */
	static #branchTexts(branches) {
		const all = [];
		for (const sequence of branches) {
			const texts = RegexGate.#texts(sequence);
			if (texts === null) {
				return null;
			}
			all.push(...texts);
		}
		
		return all;
	}
	
	/** whether `other` can be read `shift` bytes after `text` begins: every byte set of it that overlaps `text` shares a byte with `text`'s there */
	static #shifted(text, other, shift) {
		for (let at = 0; at + shift < text.length && at < other.length; at++) {
			if (RegexGate.#intersects(text[at + shift], other[at]) === false) {
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * Whether PCRE's JIT runs a pattern without its early exit from a failed start, so a quantifier reads to the end of
	 * its run from every start: a group repeated without a bound (`(?:ab)+`; `(?:aaa)*y` over 64 KiB of `a`: 1.1 s,
	 * past that its stack gives out) or a count of two or more without a max (`[a-f0-9]{3,}!` over 64 KiB: 0.9 s). The
	 * PHP twin reads such a pattern as without the JIT. False for a pattern the parser cannot follow
	 */
	static loops(value, ci = true) {
		const tree = RegexGate.#tree(typeof value === 'string' ? value : '', ci !== false);
		
		return tree !== null && RegexGate.#loopsIn(tree);
	}
	
	/** loops() over a parsed alternation, the groups inside it included */
	static #loopsIn(branches) {
		return branches.some((sequence) => sequence.some((item) => (item.type !== 'zero' && item.reach === null && (item.type === 'group' || item.min >= 2))
			|| (item.type === 'group' && RegexGate.#loopsIn(item.branches))));
	}
	
	/**
	 * The atoms one attempt of a pattern without a quantifier reads at one start: an escape, a class or a byte is one, a
	 * zero-width assertion none, a group its widest branch. Null for a pattern with any quantifier — `* + ?` or a count,
	 * `{n}` too, which multiplies what one start reads (`\w{2000}`) — and for one the parser cannot follow. Such a
	 * pattern runs in a line on every engine, each start costing its atoms
	 */
	static width(value, ci = true) {
		const tree = RegexGate.#tree(typeof value === 'string' ? value : '', ci !== false);
		
		return tree === null ? null : RegexGate.#widthOf(tree);
	}
	
	/**
	 * width() over a parsed alternation: its widest branch, null once an item is quantified; `every`, the atoms of all its
	 * branches added (tried())
	 */
	static #widthOf(branches, every = false) {
		let widest = 0;
		for (const sequence of branches) {
			let width = 0;
			for (const item of sequence) {
				if (item.type === 'zero') {
					continue;
				}
				if (item.min !== 1 || item.max !== 1) {
					return null;
				}
				const inner = item.type === 'group' ? RegexGate.#widthOf(item.branches, every) : 1;
				if (inner === null) {
					return null;
				}
				width += inner;
			}
			widest = every ? widest + width : Math.max(widest, width);
		}
		
		return widest;
	}
	
	/**
	 * The atoms one start of a pattern without a quantifier may compare: every branch of every alternation, as a start
	 * tries each in turn (95 branches `..X` compare 285 atoms where width() says 3). Null where width() is — the PHP
	 * twin's tried()
	 */
	static tried(value, ci = true) {
		const tree = RegexGate.#tree(typeof value === 'string' ? value : '', ci !== false);
		
		return tree === null ? null : RegexGate.#widthOf(tree, true);
	}
	
	/**
	 * The most bytes a match of a pattern reads where every branch opens with `^`: a kernel runs it from the subject's
	 * start alone (no `m` flag), so it reads nothing past them, and their one byte after (a `\b` there) — the PHP twin's
	 * reach(). Null where a branch does not open with `^`, holds an unbounded quantifier (`*`, `+`, `{n,}`) or a `$`,
	 * which reads the subject's end, or the parser cannot follow the pattern
	 */
	static reach(value, ci = true) {
		const tree = RegexGate.#tree(typeof value === 'string' ? value : '', ci !== false);
		if (tree === null || tree.some((sequence) => (sequence[0]?.type === 'zero' && sequence[0].anchor === '^') === false)) {
			return null;
		}
		
		return RegexGate.#reachOf(tree);
	}
	
	/** reach() over a parsed alternation: its farthest branch, each item its count's reach over what one round reads; null once one is unbounded or a `$` */
	static #reachOf(branches) {
		let farthest = 0;
		for (const sequence of branches) {
			let reach = 0;
			for (const item of sequence) {
				if (item.type === 'zero') {
					if (item.anchor === '$') {
						return null;
					}
					continue;
				}
				const inner = item.type === 'group' ? RegexGate.#reachOf(item.branches) : 1;
				if (item.reach === null || inner === null) {
					return null;
				}
				reach += item.reach * inner;
			}
			farthest = Math.max(farthest, reach);
		}
		
		return farthest;
	}
	
	/**
	 * Byte sets every match of a pattern holds a byte of: a subject without a byte of one of them cannot match, which a
	 * scan tells (Kernel's #regexFind()). An item a branch cannot skip holds its set (a group its whole set and what its
	 * branches hold); several branches hold the union of the smallest set each holds. Kept: sets of NEEDS_BYTES_MAX
	 * ASCII bytes at most, NEEDS_MAX of them, those without a letter or digit first (honest text lacks them more often),
	 * then the smallest. Empty where a match may hold no byte, or the parser cannot follow the pattern — the PHP twin's
	 * needs()
	 *
	 * @returns {string[]}
	 */
	static needs(value, ci = true) {
		const tree = RegexGate.#tree(typeof value === 'string' ? value : '', ci !== false);
		if (tree === null) {
			return [];
		}
		const kept = new Map();
		for (const set of RegexGate.#needsOf(tree)) {
			const bytes = RegexGate.#bytesOf(set);
			// past ASCII the engines need not fold case alike, and a record keeps the sets as JSON
			if (bytes !== '' && bytes.length <= RegexGate.NEEDS_BYTES_MAX && /[\x80-\xff]/.test(bytes) === false) {
				kept.set(bytes, [/[A-Za-z0-9]/.test(bytes) ? 1 : 0, bytes.length, bytes]);
			}
		}
		const order = (a, b) => a[0] - b[0] || a[1] - b[1] || (a[2] < b[2] ? -1 : (a[2] > b[2] ? 1 : 0));
		
		return [...kept.values()].sort(order).slice(0, RegexGate.NEEDS_MAX).map((entry) => entry[2]);
	}
	
	/** needs() over a parsed alternation, as sets: a single branch's every one, several branches' the union of each one's smallest; none once a branch holds none */
	static #needsOf(branches) {
		let union = null;
		for (const sequence of branches) {
			const held = [];
			for (const item of sequence) {
				if (item.type === 'zero' || item.nullable) {
					continue;
				}
				held.push(item.set);
				if (item.type === 'group') {
					held.push(...RegexGate.#needsOf(item.branches));
				}
			}
			if (branches.length === 1 || held.length === 0) {
				return held;
			}
			// the smallest, the first of equals
			held.sort((a, b) => RegexGate.#bitsOf(a) - RegexGate.#bitsOf(b));
			union = union === null ? held[0] : union | held[0];
		}
		
		return union === null ? [] : [union];
	}
	
	/**
	 * Words every match of a pattern holds one of whole, lowercase: in each branch the best of its runs and of the
	 * groups it cannot skip (#sequenceWords()), every branch's together, a word that holds another dropped
	 * (#keptWords()). A run is items that each read one ASCII byte (a letter's other case beside it, under `ci` or in a
	 * class) an exact count, or a group read once whose every branch is such a run (#spellings()), with nothing but
	 * zero-width assertions between them: `\s(?:href|src)=` holds `href=` or `src=`. A subject that holds none of them,
	 * ASCII case folded, cannot match, which a search tells (Kernel's #regexFind()): a page of `<p>` under
	 * `<script[^>]*>`, which holds a byte of every set needs() names. Empty where a branch holds no word of two bytes,
	 * past LITERALS_MAX words, or where the parser cannot follow the pattern — the PHP twin's literals()
	 *
	 * @returns {string[]}
	 */
	static literals(value, ci = true) {
		const tree = RegexGate.#tree(typeof value === 'string' ? value : '', ci !== false);
		
		return tree === null ? [] : (RegexGate.#alternationWords(tree)?.words ?? []);
	}
	
	/**
	 * The most bytes a match of a pattern reads before the word of literals() it holds starts: the items before its run
	 * or group at their reach, and for a word dropped for one it holds, that one's place in it (`\s(?:src|extsrc)=` 4).
	 * Only there can a start find its word, so a long subject is read a start at a time around the places its words
	 * stand (Kernel's #wordsRead()). Null where an item before a word is unbounded, or literals() names none — the PHP
	 * twin's literalsBack()
	 *
	 * @returns {number|null}
	 */
	static literalsBack(value, ci = true) {
		const tree = RegexGate.#tree(typeof value === 'string' ? value : '', ci !== false);
		
		return tree === null ? null : (RegexGate.#alternationWords(tree)?.back ?? null);
	}
	
	/**
	 * literals() and literalsBack() over a parsed alternation: each branch's best words together, else, past LITERALS_MAX,
	 * each branch's best single word; null where a branch holds none — the PHP twin's alternationWords()
	 */
	static #alternationWords(branches) {
		const bests = [];
		const singles = [];
		for (const sequence of branches) {
			const words = RegexGate.#sequenceWords(sequence);
			if (words === null) {
				return null;
			}
			for (const word of words.best.words) {
				bests.push([word, words.best.back]);
			}
			singles.push(words.single === null ? null : [words.single.words[0], words.single.back]);
		}
		
		return RegexGate.#keptWords(bests) ?? (singles.includes(null) ? null : RegexGate.#keptWords(singles));
	}
	
	/**
	 * the words a sequence's every match holds one of: each run of spelled items as it grows, their spellings crossed in
	 * turn up to WORDS_MAX, a run opening where none ran into it or right past a group; and each group the sequence cannot
	 * skip, its own alternation's words. `best`, the one whose shortest word is longest, of equals the one of fewer words,
	 * the first of those; `single`, the best of one word; each one's `back` what the items before it read at most, null
	 * once one is unbounded. Null where none holds words of two bytes — the PHP twin's sequenceWords()
	 */
	static #sequenceWords(sequence) {
		// the items that read a byte (a zero-width assertion reads none: the bytes either side of it stay adjacent), each
		// with what the items before it read at most, null once one is unbounded, and its spellings
		const items = [];
		let reach = 0;
		for (const item of sequence) {
			if (item.type === 'zero') {
				continue;
			}
			items.push([item, reach, RegexGate.#spellings(item)]);
			const inner = item.type === 'group' ? RegexGate.#reachOf(item.branches) : 1;
			reach = reach === null || item.reach === null || inner === null ? null : reach + item.reach * inner;
		}
		const candidates = [];
		for (const [at, [item, before, spellings]] of items.entries()) {
			// a group a match cannot skip holds a word of its own alternation
			if (spellings === null && item.type === 'group' && item.nullable === false) {
				const inner = RegexGate.#alternationWords(item.branches);
				candidates.push(inner === null ? null : {words: inner.words, back: before === null || inner.back === null ? null : before + inner.back});
			}
			// a spelled item a run from before reaches opens none: a byte crosses into a run whatever it holds
			const previous = items[at - 1] ?? null;
			if (spellings === null || (previous !== null && previous[2] !== null && previous[0].type !== 'group')) {
				continue;
			}
			let run = [''];
			for (let next = at; next < items.length && items[next][2] !== null && run.length * items[next][2].length <= RegexGate.WORDS_MAX; next++) {
				run = RegexGate.#crossed(run, items[next][2]);
				candidates.push(RegexGate.#keptWords(run.map((word) => [word, before])));
			}
		}
		const found = candidates.filter((candidate) => candidate !== null);
		if (found.length === 0) {
			return null;
		}
		const better = (best, other) => RegexGate.#betterWords(best, other);
		
		return {best: found.reduce(better, null), single: found.filter((candidate) => candidate.words.length === 1).reduce(better, null)};
	}
	
	/**
	 * every spelling an item reads where it reads a few exact ones, lowercase: one ASCII byte an exact count, LITERAL_MAX
	 * bytes at most, or a group read once whose every branch spells, its zero-width assertions aside, WORDS_MAX spellings
	 * at most; null for any other item — the PHP twin's spellings()
	 */
	static #spellings(item) {
		if (item.min !== item.max) {
			return null;
		}
		if (item.type === 'set') {
			const byte = RegexGate.#literalOf(item.set);
			
			return byte === null ? null : [byte.repeat(Math.min(item.min, RegexGate.LITERAL_MAX))];
		}
		if (item.min !== 1) {
			return null;
		}
		const spellings = [];
		for (const sequence of item.branches) {
			let spelled = [''];
			for (const inner of sequence) {
				if (inner.type === 'zero') {
					continue;
				}
				const each = RegexGate.#spellings(inner);
				if (each === null || spelled.length * each.length > RegexGate.WORDS_MAX) {
					return null;
				}
				spelled = RegexGate.#crossed(spelled, each);
			}
			spellings.push(...spelled);
		}
		const unique = [...new Set(spellings)];
		
		return unique.length > RegexGate.WORDS_MAX ? null : unique;
	}
	
	/** each of `heads` followed by each of `tails`, LITERAL_MAX bytes at most, each once — the PHP twin's crossed() */
	static #crossed(heads, tails) {
		const crossed = [];
		for (const head of heads) {
			for (const tail of tails) {
				crossed.push((head + tail).slice(0, RegexGate.LITERAL_MAX));
			}
		}
		
		return [...new Set(crossed)];
	}
	
	/**
	 * words found, each with how far into a match it starts at most, as literals() names them: each once, in order, a
	 * word that holds another dropped; `back`, the farthest a kept word starts. Null past LITERALS_MAX words, or where one
	 * is shorter than two bytes — the PHP twin's keptWords()
	 */
	static #keptWords(found) {
		const words = [...new Set(found.map(([word]) => word))];
		// many words seldom come down to a few: past these the pairs are not compared
		if (words.length > RegexGate.LITERALS_MAX * RegexGate.WORDS_MAX) {
			return null;
		}
		const kept = words.filter((word) => words.some((other) => other !== word && word.includes(other)) === false);
		if (kept.length === 0 || kept.length > RegexGate.LITERALS_MAX || Math.min(...kept.map((word) => word.length)) < 2) {
			return null;
		}
		let back = 0;
		for (const [word, start] of found) {
			const one = kept.find((each) => word.includes(each));
			back = back === null || start === null ? null : Math.max(back, start + word.indexOf(one));
		}
		
		return {words: kept, back};
	}
	
	/** the better of two candidates for a branch's words: the one whose shortest word is longer, of equals the one of fewer words, else `best` — the PHP twin's betterWords() */
	static #betterWords(best, other) {
		if (best === null || other === null) {
			return best ?? other;
		}
		const shortest = (words) => Math.min(...words.words.map((word) => word.length));
		const [mine, theirs] = [shortest(other), shortest(best)];
		
		return mine > theirs || (mine === theirs && other.words.length < best.words.length) ? other : best;
	}
	
	/**
	 * Two words with one counted class between them, a pattern's only items (`select.+from`, `union[\s\S]{0,40}select`):
	 * `one` and `two`, each of bytes read once (#literalOf(), lowercase), two bytes at least; `stops`, the bytes the class
	 * leaves out; `min` and `max`, its count, max null for none. A match starts where `one` stands and holds `two` past at
	 * least `min` and at most `max` bytes of the class, so a long subject is read by the words' places and the class's
	 * stops (Kernel's #gapRead()). Null for any other pattern: a group, an anchor or `\b`, a third item, a word under two
	 * bytes, a class that holds some bytes past ASCII and not all (the engines need not fold those alike), or one the
	 * parser cannot follow — the PHP twin's gap()
	 *
	 * @returns {{one: string, two: string, stops: string, min: number, max: number|null}|null}
	 */
	static gap(value, ci = true) {
		const tree = RegexGate.#tree(typeof value === 'string' ? value : '', ci !== false);
		if (tree === null || tree.length !== 1) {
			return null;
		}
		const words = ['', ''];
		let gap = null;
		for (const item of tree[0]) {
			if (item.type !== 'set') {
				return null;
			}
			// a byte read once belongs to the word the class has not yet passed, or to the one after it
			const byte = item.min === 1 && item.max === 1 ? RegexGate.#literalOf(item.set) : null;
			if (byte !== null) {
				words[gap === null ? 0 : 1] += byte;
				continue;
			}
			if (gap !== null || words[0] === '') {
				return null;
			}
			gap = item;
		}
		if (gap === null || words[0].length < 2 || words[1].length < 2) {
			return null;
		}
		const high = gap.set >> 128n;
		if (high !== 0n && high !== (1n << 128n) - 1n) {
			return null;
		}
		// the bytes the class leaves out, in order
		let stops = '';
		for (let byte = 0; byte < 256; byte++) {
			if (((gap.set >> BigInt(byte)) & 1n) === 0n) {
				stops += String.fromCharCode(byte);
			}
		}
		
		return {one: words[0], two: words[1], stops, min: gap.min, max: gap.reach};
	}
	
	/**
	 * The word every match of a pattern opens with, and what one start of it costs: a pattern of one branch that holds an
	 * unbounded quantifier, its opening items (a zero-width assertion reads no byte) each one ASCII byte at an exact
	 * count, two bytes at least, lowercase as literals() names them. Every match starts where the word stands, ASCII case
	 * folded, and nowhere else, so a subject is read a start at a time (Kernel's #wordRead()). `cost`, cost() at
	 * RUN_COST_MAX: one start that reads that far; `slope`, what each byte a start reads past it adds, where cost() grows
	 * no faster than a line past it (from twice RUN_COST_MAX to four times by no more than from once to twice); `free` and
	 * `bounded`, how far a start reads (#spanOf()); `under`, what one start reading 1, 2, 4 … 512 bytes costs, with no
	 * credit for its prefix (#startCost()). Null for any other pattern, or one the parser cannot follow — the PHP twin's
	 * opening()
	 *
	 * @returns {{word: string, cost: number, slope: number, under: number[], free: string, bounded: number}|null}
	 */
	static opening(value, ci = true) {
		const tree = RegexGate.#tree(typeof value === 'string' ? value : '', ci !== false);
		if (tree === null || tree.length !== 1 || RegexGate.#holdsUnbounded(tree[0]) === false) {
			return null;
		}
		let word = '';
		for (const item of tree[0]) {
			if (item.type === 'zero') {
				continue;
			}
			const byte = item.type === 'set' && item.min === item.max ? RegexGate.#literalOf(item.set) : null;
			if (byte === null || word.length >= RegexGate.LITERAL_MAX) {
				break;
			}
			word += byte.repeat(Math.min(item.min, RegexGate.LITERAL_MAX - word.length));
		}
		if (word.length < 2) {
			return null;
		}
		const most = RegexGate.RUN_COST_MAX;
		const once = RegexGate.cost(value, ci, most);
		const twice = RegexGate.cost(value, ci, 2 * most);
		const fourfold = RegexGate.cost(value, ci, 4 * most);
		// a cost that grows faster than a line past RUN_COST_MAX has no slope to charge a start by
		if (once === null || twice === null || fourfold === null || fourfold >= RegexGate.#COST_SATURATION || fourfold - twice > 2 * (twice - once)) {
			return null;
		}
		const under = [];
		for (let reach = 1; reach < most; reach *= 2) {
			const cost = RegexGate.#startCost(tree[0], reach);
			if (cost === null) {
				return null;
			}
			under.push(cost);
		}
		
		return {word, cost: once, slope: Math.ceil((twice - once) / most), under, ...RegexGate.#spanOf(tree[0])};
	}
	
	/**
	 * what one start of a sequence costs where its unbounded items read `reach` bytes, with no credit for a prefix it must
	 * open with (cost() gives one below RUN_COST_MAX): a start at a place its word stands passes the prefix. Null past the
	 * gate's steps, or at its saturation — the PHP twin's startCost()
	 */
	static #startCost(sequence, reach) {
		RegexGate.#stepsLeft = RegexGate.STEPS_MAX;
		try {
			const cost = RegexGate.#walked([sequence], reach);
			
			return cost >= RegexGate.#COST_SATURATION ? null : cost;
		} catch (error) {
			if (error !== RegexGate.#OUT_OF_STEPS) {
				throw error;
			}
			return null;
		} finally {
			RegexGate.#stepsLeft = null;
		}
	}
	
	/**
	 * How far one start of a sequence reads: `free`, the bytes no unbounded item can read (nor any item of a group that
	 * holds one), listed; `bounded`, the most bytes its other items that can read a free byte read together. Only those
	 * read one, so a start reads no further than the free byte past `bounded` of them: `.` stops at a line's end, and
	 * `select.+from` over lines reads a line a start — the PHP twin's spanOf()
	 *
	 * @returns {{free: string, bounded: number}}
	 */
	static #spanOf(sequence) {
		// a group's set is every byte any item in it reads
		let read = 0n;
		for (const item of sequence) {
			if (item.type !== 'zero' && RegexGate.#holdsUnbounded([item])) {
				read |= item.set;
			}
		}
		let bounded = 0;
		for (const item of sequence) {
			if (item.type !== 'zero' && RegexGate.#holdsUnbounded([item]) === false && (item.set & ~read) !== 0n) {
				bounded += RegexGate.#longest([item]);
			}
		}
		let free = '';
		for (let byte = 0; byte < 256; byte++) {
			if (((read >> BigInt(byte)) & 1n) === 0n) {
				free += String.fromCharCode(byte);
			}
		}
		
		return {free, bounded};
	}
	
	/** the most bytes a sequence of items without an unbounded one reads: each item its max count times one byte, a group's its longest branch — the PHP twin's longest() */
	static #longest(sequence) {
		let bytes = 0;
		for (const item of sequence) {
			if (item.type === 'zero') {
				continue;
			}
			const width = item.type === 'group' ? Math.max(0, ...item.branches.map((branch) => RegexGate.#longest(branch))) : 1;
			bytes += item.max * width;
		}
		
		return bytes;
	}
	
	/** the one ASCII byte a set reads, lowercase: a byte alone, or a letter in both cases; null for any other set — the PHP twin's literalOf() */
	static #literalOf(set) {
		const bytes = RegexGate.#bytesOf(set);
		const first = bytes.length === 0 ? 128 : bytes.charCodeAt(0);
		const capital = first >= 65 && first <= 90;
		if (bytes.length === 1 && first < 128) {
			return String.fromCharCode(capital ? first | 32 : first);
		}
		if (bytes.length === 2 && capital && bytes.charCodeAt(1) === (first | 32)) {
			return String.fromCharCode(first | 32);
		}
		
		return null;
	}
	
	/**
	 * the bytes a match can start on, as the PHP twin's firstBytes() names them: null where it starts on more than
	 * FIRST_BYTES_MAX, can start on nothing (an empty branch), or the parser cannot follow it
	 */
	static firstBytes(value, ci = true) {
		const tree = RegexGate.#tree(typeof value === 'string' ? value : '', ci !== false);
		if (tree === null) {
			return null;
		}
		let first = 0n;
		for (const sequence of tree) {
			first |= RegexGate.#startsOf(sequence);
		}
		let bytes = '';
		for (let byte = 0; byte < 256; byte++) {
			if (((first >> BigInt(byte)) & 1n) === 1n) {
				bytes += String.fromCharCode(byte);
				if (bytes.length > RegexGate.FIRST_BYTES_MAX) {
					return null;
				}
			}
		}
		
		return bytes;
	}
	
	/** how many bytes a set holds */
	static #bitsOf(set) {
		let count = 0;
		for (let rest = set; rest > 0n; rest &= rest - 1n) {
			count++;
		}
		
		return count;
	}
	
	/** the bytes a set holds, in order, cut one past NEEDS_BYTES_MAX */
	static #bytesOf(set) {
		let bytes = '';
		for (let byte = 0; byte < 256 && bytes.length <= RegexGate.NEEDS_BYTES_MAX; byte++) {
			if (((set >> BigInt(byte)) & 1n) === 1n) {
				bytes += String.fromCharCode(byte);
			}
		}
		
		return bytes;
	}
	
	/**
	 * What flows along a sequence: `open`, every byte an unbounded quantifier still in reach could swallow; `chain`,
	 * the bytes of the small counts in the current overlapping run, and `choices`, the product of their choices;
	 * `countSet` and `counts`, the same run read for its counts' own choices alone; `costSet` and `cost`, the same run
	 * read for what one start of it reads (cost()), `spent`, what the runs it ended read, and `sep`, the bytes of the
	 * separator right before, null when none is. The row the cost run reads since its ways last changed (#row()):
	 * `atoms`, its required single atoms, `first` the first one's bytes, `like` how many of them share a byte with it,
	 * `extra` the items every way passed over without a choice, and `base` the ways. `ways`, the ways the cost run's
	 * choices make, and `dup`, the most of them that can end at one position: past a byte the run cannot swallow only
	 * those go on, each reading all that follows; `start`, the cost the run had when it began, which it has read only
	 * once it grows past
	 */
	static #emptyChain() {
		return {open: 0n, chain: 0n, choices: 1, countSet: 0n, counts: 1, costSet: 0n, cost: 1, spent: 0, sep: null, atoms: 0, first: null, like: 0, extra: 0,
			base: 1, ways: 1, dup: 1, start: 1};
	}
	
	/**
	 * each branch from the same entry; the exit is the union of the branches' sets and the worst of their choices.
	 * `seen` carries the first conflict met, the highest cost of one run (`cost`) and of the runs one after another
	 * (`total`), and what an unbounded item weighs. A start tries every branch, so what the branches that can start on
	 * the same byte add to the entry's cost adds up (`\w{1000}!|\w{1000}#` 1999), and so do their ways out; branches
	 * that cannot (`\.\./|%2e%2e`) never both go past their first byte at one position. A row (#row()) goes on past the
	 * alternation where any branch ends on one, read by the ways out of all of them: `(?:a|b)` or `(?:a|-)` 250 times
	 * behind `\w{0,1023}` is a row of 250. `after`, the items that follow the alternation, for what a count's backtrack
	 * tests (#weight())
	 */
	static #walkAlternation(branches, state, seen, after = []) {
		const out = RegexGate.#emptyChain();
		const [peak, peakTotal] = [seen.cost, seen.total];
		const entry = RegexGate.#total(state);
		// by each byte a branch can start on: what the branches add to the entry's cost and to its total
		const grown = new Array(256).fill(0);
		const grownTotal = new Array(256).fill(0);
		// per branch its first bytes, the texts it can read, its ways out, the ways a row after it is read by, the ways its
		// runs make and the most of them it leaves at one position
		const exits = [];
		// what every branch's runs ended read, and whether each left its ways where its last run began
		let [spent, fresh] = [null, true];
		for (const sequence of branches) {
			RegexGate.#step(RegexGate.#STEP_BRANCH);
			// each branch's own highest cost and total, counted from the entry's
			[seen.cost, seen.total] = [state.cost, entry];
			const exit = RegexGate.#walkSequence(sequence, state, seen, after);
			const first = RegexGate.#firstOf(sequence);
			const rowed = exit.atoms + exit.extra > 0;
			spent = Math.min(spent ?? exit.spent, exit.spent);
			fresh &&= exit.cost === exit.start;
			for (let byte = 0; byte < 256; byte++) {
				if ((first >> BigInt(byte)) & 1n) {
					grown[byte] += seen.cost - state.cost;
					grownTotal[byte] += seen.total - entry;
				}
			}
			exits.push([first, seen.fanned ? RegexGate.#texts(sequence) : null, exit.cost, rowed ? exit.base : exit.cost, exit.ways, exit.dup]);
			out.open |= exit.open;
			out.chain |= exit.chain;
			out.choices = Math.max(out.choices, exit.choices);
			out.countSet |= exit.countSet;
			out.counts = Math.max(out.counts, exit.counts);
			out.costSet |= exit.costSet;
			// a separator holds only where every way ends on it: one branch
			out.sep = branches.length === 1 ? exit.sep : null;
			if (rowed) {
				[out.atoms, out.like, out.extra] = [Math.max(out.atoms, exit.atoms), Math.max(out.like, exit.like), Math.max(out.extra, exit.extra)];
				out.first = RegexGate.#union(out.first, exit.first);
			}
		}
		seen.cost = Math.max(peak, Math.min(state.cost + Math.max(...grown), RegexGate.#COST_SATURATION));
		seen.total = Math.max(peakTotal, Math.min(entry + Math.max(...grownTotal), RegexGate.#COST_SATURATION));
		let bases;
		[out.cost, bases, out.ways, out.dup] = seen.fanned ? RegexGate.#fanned(exits) : [1, 1, 1, 1];
		// what the branches read stays spent, but for the ways out that go on reading, and never less than every branch ended
		out.start = fresh ? out.cost : 1;
		out.spent = Math.min(Math.max(spent, entry + Math.max(...grownTotal) - (out.cost > out.start ? out.cost : 0)), RegexGate.#COST_SATURATION);
		out.base = out.atoms + out.extra > 0 ? bases : 1;
		
		return out;
	}
	
	/**
	 * What an alternation's branches hand on, as [its ways out, the ways a row after it is read by, the ways its runs
	 * make, the most of them at one position]: a branch's own and those of every branch that can match from the same
	 * start — for the ways the same text (`,|,` twice as many), else a text the one begins the other with (`aa|aaa`).
	 * Branches of single atoms read only their texts, so `action|asyncsrc` never both match at one start; any other
	 * branch goes with every branch that starts on a byte it starts on
	 */
	static #fanned(exits) {
		let most = [1, 1, 1, 1];
		for (const [first, texts] of exits) {
			const sums = [0, 0, 0, 0];
			for (const [otherFirst, otherTexts, cost, base, ways, dup] of exits) {
				RegexGate.#step();
				if (RegexGate.#intersects(first, otherFirst) === false) {
					continue;
				}
				const either = texts === null || otherTexts === null;
				if (either || RegexGate.#alike(texts, otherTexts, true)) {
					[sums[0], sums[1], sums[2]] = [sums[0] + cost, sums[1] + base, sums[2] + ways];
				}
				if (either || RegexGate.#alike(texts, otherTexts)) {
					sums[3] += dup;
				}
			}
			most = most.map((value, at) => Math.max(value, Math.min(sums[at], RegexGate.#COST_SATURATION)));
		}
		
		return most;
	}
	
	/**
	 * The texts a branch of single atoms can read, each a list of byte sets: one per way its optional atoms (`?`, at
	 * most three) are taken or skipped. Null for any other branch
	 */
	static #texts(sequence) {
		let texts = [[]];
		for (const item of sequence) {
			RegexGate.#step();
			if (item.type === 'zero') {
				continue;
			}
			if (item.type !== 'set' || item.max !== 1 || texts.length > 4) {
				return null;
			}
			const taken = texts.map((text) => [...text, item.set]);
			texts = item.min === 0 ? [...texts, ...taken] : taken;
		}
		
		return texts;
	}
	
	/**
	 * whether two branches can read the same text: a text of each as long as the other whose sets share a byte at every
	 * place — or, with `begins`, a text of one the other's begins with
	 */
	static #alike(a, b, begins = false) {
		for (const text of a) {
			for (const other of b) {
				RegexGate.#step();
				const shorter = text.length <= other.length ? text : other;
				const longer = shorter === text ? other : text;
				if ((text.length === other.length || begins) && shorter.every((set, at) => RegexGate.#intersects(set, longer[at]))) {
					return true;
				}
			}
		}
		
		return false;
	}
	
	/**
	 * the bytes a sequence can start on: its items' up to the first that cannot be skipped, every byte where all of
	 * them can (a group's whole set stands for its first bytes)
	 */
	static #firstOf(sequence) {
		let first = 0n;
		for (const item of sequence) {
			RegexGate.#step();
			if (item.type === 'zero') {
				continue;
			}
			first |= item.set;
			if (item.nullable === false) {
				return first;
			}
		}
		
		return (1n << 256n) - 1n;
	}
	
	/**
	 * the bytes a sequence can start on as firstBytes() names them: #firstOf()'s, but a group's where one of its
	 * branches starts. A group's branch (`branch`) that all of them can skip names only its items' bytes: what follows
	 * the group is its own sequence's to name — the PHP twin's startsOf()
	 */
	static #startsOf(sequence, branch = false) {
		let first = 0n;
		for (const item of sequence) {
			RegexGate.#step();
			if (item.type === 'zero') {
				continue;
			}
			first |= item.type === 'group' ? item.branches.reduce((union, each) => union | RegexGate.#startsOf(each, true), 0n) : item.set;
			if (item.nullable === false) {
				return first;
			}
		}
		
		return branch ? first : (1n << 256n) - 1n;
	}
	
	/**
	 * An unbounded item meeting `open` is the conflict, and so is a run of
	 * overlapping small counts past BOUNDED_CHOICES_MAX, or its counts past
	 * COUNT_CHOICES_MAX. An optional or zero-width item leaves the runs open;
	 * a required item ends a run only when that run cannot swallow the item's
	 * bytes. `after`, the items that follow the sequence. The entry state is
	 * the caller's and stays as it was
	 */
	static #walkSequence(sequence, entry, seen, after = []) {
		let state = {...entry};
		for (const [index, item] of sequence.entries()) {
			if (item.type === 'zero') {
				continue;
			}
			RegexGate.#step(RegexGate.#STEP_ITEM);
			// a group that runs once (or not at all) is followed inside
			if (item.type === 'group' && item.max !== null && item.max <= 1) {
				let inner = RegexGate.#walkAlternation(item.branches, state, seen, RegexGate.#follows(sequence, index, after));
				if (item.min === 0 || item.nullable) {
					inner = RegexGate.#skipped(inner, state, item.min === 0, seen);
				}
				// and is a choice itself: one way per branch, one more when it may
				// be skipped — forty `(?:x)?` before a `y` are 2^40 ways on a near-miss;
				// to the counts' run only the skip is a choice, and the cost's ways out are the walk's above
				const ways = item.branches.length + (item.min === 0 ? 1 : 0);
				if (ways > 1) {
					// the group's own work is its alternation's peak; the ways out only weigh with what follows,
					// as `%2f|%5c` both start on `%` but never both end
					const [peak, total] = [seen.cost, seen.total];
					inner = RegexGate.#counted(inner, item.set, ways, item.min === 0 ? 2 : 1, item.min > 0 && item.nullable === false, seen);
					[seen.cost, seen.total] = [peak, total];
				}
				state = inner;
				continue;
			}
			const set = item.set;
			const required = item.min > 0 && item.nullable === false;
			const overlapsOpen = RegexGate.#intersects(state.open, set);
			if (item.max === null) {
				if (overlapsOpen) {
					seen.conflict ||= 'overlap';
				}
				// an optional one keeps the earlier runs in reach; a required one is the only run left
				state.open = item.min === 0 ? state.open | set : set;
			} else if (required && overlapsOpen === false) {
				// a required byte the open run cannot swallow ends it
				state.open = 0n;
			}
			// an unbounded one weighs LARGE_COUNT in the run, so `\w{1,15}\w{1,15}\w+`
			// (225 × 16) is a conflict while `\w+\d{0,3}` (16 × 4) is not — the two
			// unbounded ones meeting each other are `open`'s business — and nothing
			// among the counts' own choices
			const choices = item.max === null ? 1 : item.max - item.min + 1;
			// what one start reads through it: a count its max, a repeated group that many times its widest branch's
			// atoms, one more when it may read nothing; an unbounded one what `seen` weighs it
			const width = item.type === 'group' ? Math.max(1, RegexGate.#atomsOf(item.branches)) : 1;
			const read = item.reach === null
				? seen.unbounded
				: Math.min(Math.min(item.reach, RegexGate.#COST_SATURATION) * width + (item.min === 0 ? 1 : 0), RegexGate.#COST_SATURATION);
			// as one start pays it: its set, its laziness or what each step of its backtrack tests (#weight()); a reach of two
			// (`?`, `{1,2}`) gives back one byte at most, which the count before it pays for
			const reach = read > 2 ? Math.min(Math.floor((read * RegexGate.#weight(item, RegexGate.#follows(sequence, index, after)) + 7) / 8), RegexGate.#COST_SATURATION) : read;
			// right behind a separator it cannot match, a count only moves where its run goes on
			const separated = state.sep !== null && RegexGate.#intersects(state.sep, set) === false;
			// a required single atom the cost run can swallow is compared by every way of the run (#row())
			const atom = item.type === 'set' && item.min === 1 && item.reach === 1 && RegexGate.#intersects(state.costSet, set);
			const [before, ways] = [state.cost, state.ways];
			// with no run going on there is no row, and nothing to end
			const open = state.costSet !== 0n;
			const ends = required && open && RegexGate.#intersects(state.costSet, set) === false;
			const beside = open && required === false && reach > 1 && RegexGate.#intersects(state.costSet, set) === false;
			// the ways it makes: a count's choices, a large one's too; an unbounded one what `seen` weighs it
			const spread = item.reach === null ? seen.unbounded : Math.max(1, Math.min(item.reach, RegexGate.#COST_SATURATION) - item.min + 1);
			state = RegexGate.#counted(state, set, item.max === null ? RegexGate.LARGE_COUNT : choices, choices, required, seen, reach, separated, spread);
			if (atom) {
				state = RegexGate.#row(state, set, seen);
			} else if (open && ends === false && state.cost === before) {
				// every way of the run compares it and goes on as it was: one more item of the row
				state = RegexGate.#row(state, null, seen);
			} else if (beside) {
				// an optional count beside the run adds ways where it ended, and every way there compared it:
				// `a{0,15}b{0,15}c{0,15}…` reads each count with every way the ones before it made
				state.spent = Math.min(state.spent + ways, RegexGate.#COST_SATURATION);
				seen.total = Math.max(seen.total, RegexGate.#total(state));
			}
			// a required byte set counted exactly (`\.`, `=`, `-{2}`) is the next count's separator
			state.sep = item.type === 'set' && item.min >= 1 && item.reach === item.min ? set : null;
		}
		
		return state;
	}
	
	/**
	 * What one unit of a count's reach weighs, in eighths (#WEIGHTS): the most of its own set's, its laziness's and what
	 * each step of its backtrack tests on the byte it gave back — the items that follow it (`after`) up to the first that
	 * must read a byte, the costliest of them; each test's weight holds behind a class's count too. Where none of those
	 * items can start on a byte its set holds, it gives back nothing they could take and weighs its set alone. A count
	 * behind it is entered at every step, which a small one's few ways do not dwarf (`\w{0,255}[a-z]{1,2}x` 5 to 7 times
	 * the unit, `\w{1,4}\w{0,255}x` once). Behind an unbounded quantifier, whose run PCRE's JIT leaves early, a count
	 * weighs its ways alone, as UNBOUNDED_REACH allows four (`\w+\d{0,3}=`), and so does a byte (`.*\.phar` 1 ms a MiB)
	 */
	static #weight(item, after) {
		const weights = RegexGate.#WEIGHTS;
		let tests = weights.unit;
		let first = 0n;
		for (const [index, next] of after.entries()) {
			if (next.type === 'zero') {
				// `\b` and `$` fail at every step of a near-miss, whatever follows them
				tests = Math.max(tests, next.anchor === '' ? weights.boundary : weights.end);
				first = RegexGate.#ALL;
				break;
			}
			// the bytes it can start on: a group's are its branches' first ones
			first |= next.type === 'group' ? next.branches.reduce((bytes, branch) => bytes | RegexGate.#firstOf(branch), 0n) : next.set;
			let test = weights.test;
			if (next.type === 'group' && next.max !== null && next.max <= 1) {
				// each way into an alternation
				test = weights.group + weights.way * (next.branches.length + (next.min === 0 ? 1 : 0));
			} else if (next.reach === null || next.reach > 1) {
				// a small count it enters at every step; a large one, or one behind `+`, weighs its own reach
				test = item.reach !== null && next.reach !== null && next.reach < RegexGate.LARGE_COUNT ? weights.count : weights.unit;
			} else if (next.min === 0 && next.kind === 'byte') {
				test = weights.optional;
			} else if (next.kind === 'byte') {
				// a byte the pattern ends on is only scanned for, matching it being a match
				test = item.reach !== null && RegexGate.#reads(after.slice(index + 1))
					? Math.max(weights.unit, Math.ceil(weights.test / RegexGate.#rowLength(item.set, after.slice(index)))) : weights.unit;
			}
			tests = Math.max(tests, test);
			if (next.nullable === false) {
				break;
			}
		}
		const own = item.kind === 'class' ? weights.class : item.kind === 'group' ? weights.repeat : weights.unit;
		const weight = RegexGate.#intersects(item.set, first) ? Math.max(own, tests) : own;
		
		return Math.max(weight, item.lazy ? weights.lazy : 0);
	}
	
	/**
	 * The compares a row of single atoms at the head of `items` costs a way of a count over `set`, as #row() counts them:
	 * the atoms the count holds, at most one more than those that share a byte with the first
	 */
	static #rowLength(set, items) {
		let [atoms, like, first] = [0, 0, null];
		for (const item of items) {
			if (item.type !== 'set' || item.min !== 1 || item.reach !== 1 || RegexGate.#intersects(set, item.set) === false) {
				break;
			}
			first ??= item.set;
			atoms++;
			like += RegexGate.#intersects(first, item.set) ? 1 : 0;
		}
		
		return Math.max(1, Math.min(atoms, like + 1));
	}
	
	/** whether items must still match something: a zero-width assertion, or an item that must read a byte */
	static #reads(items) {
		return items.some((item) => item.type === 'zero' || item.nullable === false);
	}
	
	/** whether a sequence holds an unbounded quantifier (`*`, `+`, `{n,}`), in a group inside it too */
	static #holdsUnbounded(sequence) {
		return sequence.some((item) => item.type !== 'zero' && (item.reach === null || (item.type === 'group' && item.branches.some(RegexGate.#holdsUnbounded))));
	}
	
	/**
	 * Whether a backtracking engine (V8, PCRE without its JIT or without its early exit) runs a pattern in time linear
	 * in the subject: each byte is read by a few starts at most. Every branch must hold no unbounded quantifier (`*`,
	 * `+`, `{n,}`), open with `^` (one start), or keep its starts apart by how it opens (#leanBranch()). `\w+x` is not
	 * lean: every start of a run of word bytes reads the run to its end (V8: 128 KiB in 20 s). `union\s+select` and
	 * `\bon\w+\s*=` are (V8: about 15 ms a MiB). A group read once is each of its branches in its place (#ways()), and the
	 * pattern lean where every way through it is: `(?:sleep|benchmark)\s*\(` reads `sleep\s*\(` and `benchmark\s*\(`, the
	 * bytes either reads read by a few starts of each. False for a pattern the parser cannot follow — the PHP twin's lean()
	 */
	static lean(value, ci = true) {
		const tree = RegexGate.#tree(typeof value === 'string' ? value : '', ci !== false);
		
		return tree !== null && tree.every((sequence) => RegexGate.#ways(sequence).every((way) => RegexGate.#leanBranch(way)));
	}
	
	/**
	 * what one start of a lean pattern reads, way by way (#ways()), for Kernel's #runOf(): each item but a zero-width
	 * one as the bytes it reads (a table of 256), how many of them at most (`max`, null for no end; a group its count
	 * times its longest branch, #mostOf()), the fewest a set reads (`least`), whether it reads one byte once (`one`),
	 * and for such an item whether a run before it in the way can hold its bytes (`swallowed`), a run's bytes by name
	 * (`key`, its ends shared by every pattern that reads them, Kernel's #runEntries()); with each way where
	 * its first run stands (`lead`, -1 for none) and whether a start is told by the byte there (`told`): where that
	 * run is the only one, or must read a byte, a start without one of its bytes there reads no run. Null where the
	 * parser cannot follow it
	 */
	static runs(value, ci = true) {
		const tree = RegexGate.#tree(typeof value === 'string' ? value : '', ci !== false);
		if (tree === null) {
			return null;
		}
		const ways = [];
		for (const sequence of tree) {
			for (const way of RegexGate.#ways(sequence)) {
				// the bytes the runs so far can hold
				let held = 0n;
				const steps = [];
				for (const item of way) {
					if (item.type === 'zero') {
						continue;
					}
					const one = item.type === 'set' && item.min === 1 && item.max === 1;
					const table = new Uint8Array(256);
					for (let byte = 0; byte < 256; byte++) {
						table[byte] = Number((item.set >> BigInt(byte)) & 1n);
					}
					const swallowed = one && RegexGate.#intersects(item.set, held);
					// a group, read in any order, reads no fewest
					const least = item.type === 'set' ? item.min : 0;
					const key = one ? null : item.set.toString(36);
					steps.push({table, max: RegexGate.#mostOf([[item]]), least, one, swallowed, key});
					held |= one ? 0n : item.set;
				}
				// the single items before the first run read one byte each, so it stands that far past the start
				const lead = steps.findIndex((step) => step.one === false);
				const runs = steps.filter((step) => step.one === false).length;
				ways.push({steps, lead, told: lead !== -1 && (runs === 1 || steps[lead].least > 0)});
			}
		}
		
		return ways;
	}
	
	/**
	 * the most bytes one of these branches reads, its longest: each item its max count times one byte, a group's its
	 * longest branch (runs()); null where an item in it reads without end
	 */
	static #mostOf(branches) {
		let most = 0;
		for (const branch of branches) {
			let bytes = 0;
			for (const item of branch) {
				if (item.type === 'zero') {
					continue;
				}
				const width = item.type === 'group' ? RegexGate.#mostOf(item.branches) : 1;
				if (item.max === null || width === null) {
					return null;
				}
				bytes += item.max * width;
			}
			most = Math.max(most, bytes);
		}
		
		return most;
	}
	
	/** the most ways through its once-read groups lean() follows a branch by (#ways()) */
	static #WAYS_MAX = 16;
	
	/** the most ways a start may read its few-times sets by, which #leanBranch() counts as no run: `['"]?`, `\d{1,3}` */
	static #LEAN_SHORT_MAX = 4;
	
	/**
	 * A sequence's ways through the groups it reads once (no quantifier): each group's branch in its place, every
	 * combination; the sequence as it is where there would be more than #WAYS_MAX — the PHP twin's ways()
	 */
	static #ways(sequence) {
		let ways = [[]];
		for (const item of sequence) {
			const options = item.type === 'group' && item.min === 1 && item.max === 1
				? item.branches.flatMap((branch) => RegexGate.#ways(branch))
				: [[item]];
			const next = ways.flatMap((way) => options.map((option) => [...way, ...option]));
			if (next.length > RegexGate.#WAYS_MAX) {
				return [sequence];
			}
			ways = next;
		}
		
		return ways;
	}
	
	/**
	 * lean() for one branch. Its opening is the single bytes it must read before its first quantified item or group; a set
	 * read a few times at most (`['"]?`) is no quantified item, as no long run of it can hold a second start, while the ways
	 * a start reads such sets by stay #LEAN_SHORT_MAX at most.
	 * Two openings keep a second start from reading what a first one's quantified items read, but at the few bytes no
	 * item quantifies: a byte of the opening that no quantified item or group can read (`union\s+select`: a start inside
	 * the run of `\s` would need its `u` there), or `\b` before a word byte where every quantified item or group reads
	 * word bytes alone or none (`\bon\w+\s*=`: a start is a word's first byte, and none lies inside a run of word bytes)
	 */
	static #leanBranch(sequence) {
		if (RegexGate.#holdsUnbounded(sequence) === false || (sequence[0]?.type === 'zero' && sequence[0].anchor === '^')) {
			return true;
		}
		const single = (item) => item.type === 'set' && item.min === 1 && item.max === 1;
		const opening = [];
		let choices = 1;
		const sets = [];
		let word = false;
		let quantified = 0n;
		let opened = true;
		for (const item of sequence) {
			if (item.type === 'zero') {
				// `\b` before the first byte the branch reads: every start is at a word's edge
				word ||= sets.length === 0 && item.word === true;
				continue;
			}
			sets.push(item.set);
			opened &&= single(item);
			if (opened) {
				opening.push(item.set);
				continue;
			}
			// a set read a few times at most is no run a second start can lie in, while the ways such sets give one start
			// stay #LEAN_SHORT_MAX at most
			const ways = item.type === 'set' && item.max !== null ? choices * (item.max - item.min + 1) : Infinity;
			if (single(item) === false && ways <= RegexGate.#LEAN_SHORT_MAX) {
				choices = ways;
			} else if (single(item) === false) {
				quantified |= item.set;
			}
		}
		if (opening.some((set) => RegexGate.#intersects(set, quantified) === false)) {
			return true;
		}
		if (word === false || sets.length === 0) {
			return false;
		}
		const wordBytes = RegexGate.#parseEscape('\\w', {at: 0});
		// the first byte a start reads is a word byte, so a start is a word's first byte; a quantified item reads word bytes
		// alone or none, so a word's first byte lies only where one of its runs begins
		return (sets[0] & ~wordBytes & RegexGate.#ALL) === 0n
			&& sequence.every((item) => item.type === 'zero' || single(item) || (item.set & wordBytes) === item.set || (item.set & wordBytes) === 0n);
	}
	
	/**
	 * The ways out of a group that may match nothing: the ones through it (`inner`) and, past a group marked optional,
	 * the one that skips it (`state`); a branch that matches nothing is already one of the ways through. Each set keeps
	 * both ways' bytes. Both ways read what follows: a row goes on, read by the ways of both, every one of which compared
	 * the group — one more item of it. What the two have read is the larger, and what the runs they ended read no less
	 * than either keeps. A new state; the two handed in stay as they were
	 */
	static #skipped(inner, state, optional, seen) {
		const through = inner.atoms + inner.extra > 0 ? inner.base : inner.cost;
		const skip = state.atoms + state.extra > 0 ? state.base : state.cost;
		const read = Math.max(RegexGate.#total(inner), RegexGate.#total(state));
		const spent = Math.min(inner.spent, state.spent);
		let out = {...inner};
		out.open |= state.open;
		out.chain |= state.chain;
		out.choices = Math.max(out.choices, state.choices);
		out.countSet |= state.countSet;
		out.counts = Math.max(out.counts, state.counts);
		out.costSet |= state.costSet;
		// the way that skips it ends on no separator
		out.sep = null;
		if (optional === false) {
			out.cost = Math.max(out.cost, state.cost);
			out.spent = Math.max(out.spent, state.spent);
			[out.ways, out.dup] = [Math.max(out.ways, state.ways), Math.max(out.dup, state.dup)];
			out.start = Math.min(out.cost, Math.max(out.start, state.start));
			
			return out;
		}
		[out.ways, out.dup] = [Math.min(out.ways + state.ways, RegexGate.#COST_SATURATION), Math.min(out.dup + state.dup, RegexGate.#COST_SATURATION)];
		out.first = RegexGate.#union(out.first, state.first);
		[out.atoms, out.like, out.extra] = [Math.max(out.atoms, state.atoms), Math.max(out.like, state.like), Math.max(out.extra, state.extra) + 1];
		[out.base, out.spent, out.start] = [Math.min(through + skip, RegexGate.#COST_SATURATION), spent, 1];
		out = RegexGate.#read(out, seen);
		out.spent = Math.max(spent, read - out.cost);
		seen.total = Math.max(seen.total, RegexGate.#total(out));
		
		return out;
	}
	
	/**
	 * The cost run after one more item of its row: a required single atom the run can swallow (`set`), or an item every
	 * way of it compares and goes on past without a choice (null). Each way reads the row from where it ends, so 250
	 * `\w` behind `\w{0,1023}` cost 1024 × 250, as `\w{250}` does (JIT 68 s a MiB). A position goes past the first atom
	 * only where its byte matches it, so the atoms count at most one more than those that share a byte with the first
	 * (`\.php` behind `[^/]+` counts 2, not 4); every other item counts one, an optional byte or group the run skips
	 * included. The row starts where the run's ways last changed, its ways then the cost (`base`). A new state
	 */
	static #row(entry, set, seen) {
		const state = {...entry};
		if (state.atoms + state.extra === 0) {
			[state.first, state.like, state.base] = [null, 0, state.cost];
		}
		if (set === null) {
			state.extra++;
		} else {
			state.first ??= set;
			state.atoms++;
			state.like += RegexGate.#intersects(state.first, set) ? 1 : 0;
		}
		
		return RegexGate.#read(state, seen);
	}
	
	/** the cost run as its row has it: the row's ways times its atoms, at most one more than those like the first, and its other items. A new state */
	static #read(entry, seen) {
		const state = {...entry};
		state.cost = Math.min(state.base * (Math.min(state.atoms, state.like + 1) + state.extra), RegexGate.#COST_SATURATION);
		seen.cost = Math.max(seen.cost, state.cost);
		seen.total = Math.max(seen.total, RegexGate.#total(state));
		
		return state;
	}
	
	/**
	 * The runs after one more item with `choices` ways through it, `counts` of them its counts' own, `reach` what one
	 * start reads through it (#run()); `separated`, whether it stands right behind a separator its set cannot match,
	 * `spread` the ways it makes. A required item the cost run cannot swallow ends it, what it read then spent; a row
	 * ends with the run or where its ways change. A new state; the one handed in stays as it was
	 */
	static #counted(entry, set, choices, counts, required, seen, reach = 1, separated = false, spread = 1) {
		const state = {...entry};
		[state.chain, state.choices] = RegexGate.#run(state.chain, state.choices, set, choices, required);
		[state.countSet, state.counts] = RegexGate.#run(state.countSet, state.counts, set, counts, required);
		const cost = state.cost;
		const open = state.costSet !== 0n;
		const overlaps = RegexGate.#intersects(state.costSet, set);
		const ends = required && open && overlaps === false;
		[state.costSet, state.cost] = RegexGate.#costRun(state.costSet, state.cost, set, reach, required, separated, state.dup);
		// past a byte that ends the run only the ways that stood at one position go on; a count the run overlaps, or
		// one with no run going on, stacks at most its choices of them on one position, one behind a separator none;
		// one the run cannot reach spreads only the ways at the run's end
		if (ends) {
			state.ways = Math.min(state.dup * spread, RegexGate.#COST_SATURATION);
		} else if (spread > 1 && (overlaps || open === false)) {
			[state.ways, state.dup] = [Math.min(state.ways * spread, RegexGate.#COST_SATURATION), separated ? state.dup : Math.min(state.dup * spread, state.ways)];
		} else if (spread > 1) {
			state.ways = Math.min(state.ways + state.dup * (spread - 1), RegexGate.#COST_SATURATION);
		}
		if (ends || state.cost !== cost) {
			state.spent = ends && cost > 1 ? Math.min(state.spent + cost, RegexGate.#COST_SATURATION) : state.spent;
			[state.atoms, state.extra, state.like, state.first] = [0, 0, 0, null];
		}
		if (ends) {
			// the ways that go on have read nothing past the byte yet; a count that ends the run reads at once
			state.start = reach > 1 ? 1 : state.cost;
		}
		seen.cost = Math.max(seen.cost, state.cost);
		seen.total = Math.max(seen.total, RegexGate.#total(state));
		if (seen.conflict === '' && state.choices > RegexGate.BOUNDED_CHOICES_MAX) {
			seen.conflict = 'overlap';
		}
		if (seen.conflict === '' && state.counts > RegexGate.COUNT_CHOICES_MAX) {
			seen.conflict = 'counts';
		}
		
		return state;
	}
	
	/**
	 * One run — its bytes and the product of its choices — after one more item
	 * with `choices` ways through it: an item with a choice multiplies the run it
	 * overlaps or starts one; a required item the run cannot swallow ends it. The
	 * product stops one past BOUNDED_CHOICES_MAX, which both runs' limits already
	 * refuse, as the PHP twin's integer must
	 */
	static #run(bytes, product, set, choices, required) {
		const overlaps = RegexGate.#intersects(bytes, set);
		if (choices > 1) {
			if (overlaps) {
				return [bytes | set, Math.min(product * choices, RegexGate.BOUNDED_CHOICES_MAX + 1)];
			}
			
			return required ? [set, choices] : [bytes | set, Math.max(product, choices)];
		}
		
		return required && overlaps === false ? [0n, 1] : [bytes, product];
	}
	
	/**
	 * The cost run — its bytes and what one start reads — after one more item reading `reach`: one the run overlaps
	 * multiplies it (behind a separator (`separated`) by SEPARATED_WAYS, or the item's own where that is more); with no
	 * run going on, every way goes on into it. A required item the run cannot swallow ends it, the `dup` ways that stood
	 * at one position going on; an optional one adds its reach for those ways
	 */
	static #costRun(bytes, product, set, reach, required, separated, dup) {
		if (reach <= 1) {
			return required && bytes !== 0n && RegexGate.#intersects(bytes, set) === false ? [0n, dup] : [bytes, product];
		}
		if (RegexGate.#intersects(bytes, set) || bytes === 0n) {
			const grown = separated && RegexGate.#intersects(bytes, set) ? Math.max(product * RegexGate.SEPARATED_WAYS, reach) : product * reach;
			
			return [bytes | set, Math.min(grown, RegexGate.#COST_SATURATION)];
		}
		
		return required ? [set, Math.min(dup * reach, RegexGate.#COST_SATURATION)] : [bytes | set, Math.min(product + dup * (reach - 1), RegexGate.#COST_SATURATION)];
	}
	
	/**
	 * What one start has read so far: the runs ended and the one going on, once it read past what it began with — a run
	 * without a choice nothing (the items it passes are dwarfed by the runs with one), nor the ways a run that ended
	 * left at the end of the pattern
	 */
	static #total(state) {
		return Math.min(state.spent + (state.cost > state.start ? state.cost : 0), RegexGate.#COST_SATURATION);
	}
	
	/** two rows' first atoms as one: either one where the other is none */
	static #union(a, b) {
		return a === null || b === null ? a ?? b : a | b;
	}
	
	/** whether two byte sets share a byte */
	static #intersects(a, b) {
		return (a & b) !== 0n;
	}
	
	/** branches := sequence ('|' sequence)* — null when the pattern is not one this parser follows */
	static #parseAlternation(value, cursor, ci) {
		const branches = [];
		while (true) {
			const sequence = RegexGate.#parseSequence(value, cursor, ci);
			if (sequence === null) {
				return null;
			}
			branches.push(sequence);
			if ((value[cursor.at] ?? '') !== '|') {
				return branches;
			}
			cursor.at++;
		}
	}
	
	/**
	 * Items up to a `|`, a `)` or the end: each a byte set (or a group, or a
	 * zero-width assertion) with its quantifier's min and max (null = no max,
	 * a large count's too), its reach, the count's own max (null = none),
	 * whether it is lazy, and its kind: how a set was written — `byte` one
	 * byte (`a`, `\.`, `[a]`), `short` a shorthand, `.` or every byte but one
	 * (`[^/]`), `class` any other class — or `group`
	 */
	static #parseSequence(value, cursor, ci) {
		const items = [];
		while (cursor.at < value.length && value[cursor.at] !== '|' && value[cursor.at] !== ')') {
			const char = value[cursor.at];
			if (char === '^' || char === '$') {
				items.push({type: 'zero', anchor: char});
				cursor.at++;
				continue;
			}
			let item;
			if (char === '(') {
				cursor.at++;
				// only `(?:` and `(?<name>` are followed; any other `(?` construct is not
				if ((value[cursor.at] ?? '') === '?') {
					if ((value[cursor.at + 1] ?? '') === ':') {
						cursor.at += 2;
					} else {
						const named = RegexGate.#matchAt(/\?<[A-Za-z_]\w*>/y, value, cursor.at);
						if (named === null) {
							return null;
						}
						cursor.at += named[0].length;
					}
				}
				const branches = RegexGate.#parseAlternation(value, cursor, ci);
				if (branches === null || (value[cursor.at] ?? '') !== ')') {
					return null;
				}
				cursor.at++;
				item = {type: 'group', branches, set: RegexGate.#unionOf(branches), nullable: RegexGate.#nullableOf(branches), kind: 'group'};
			} else {
				let kind = 'byte';
				if (char === '[') {
					const member = RegexGate.#matchAt(RegexGate.#ONE_MEMBER, value, cursor.at);
					kind = member === null ? 'class' : member[1] === '^' ? 'short' : 'byte';
				} else if (char === '.' || (char === '\\' && RegexGate.#isShorthand(value[cursor.at + 1] ?? ''))) {
					kind = 'short';
				}
				const set = RegexGate.#parseAtom(value, cursor, ci);
				// `\b`, `\B`: zero-width, and no quantifier is read after them; `word` tells `\b` (lean())
				if (set === null) {
					items.push({type: 'zero', anchor: '', word: value[cursor.at - 1] === 'b'});
					continue;
				}
				item = {type: 'set', set, nullable: false, kind};
			}
			const [min, max, reach, lazy] = RegexGate.#parseQuantifier(value, cursor);
			item.min = min;
			item.max = max;
			item.reach = reach;
			item.lazy = lazy;
			item.nullable = item.nullable || min === 0;
			items.push(item);
		}
		
		return items;
	}
	
	/** whether a count's max makes it unbounded to the gate: none at all, or LARGE_COUNT and above */
	static #isUnboundedMax(max) {
		return max === null || max >= RegexGate.LARGE_COUNT;
	}
	
	/**
	 * `* + ? {n} {n,} {n,m}`, a lazy `?` after any of them, as [min, max, reach,
	 * lazy]: max null for none and for a large count, reach the count's own max
	 * (null for none); [1, 1, 1, false] when none follows (a `{` that is no
	 * count is a literal, read as an atom)
	 */
	static #parseQuantifier(value, cursor) {
		const char = value[cursor.at] ?? '';
		let quantifier;
		if (char === '*' || char === '+' || char === '?') {
			quantifier = char === '?' ? [0, 1, 1] : [char === '+' ? 1 : 0, null, null];
			cursor.at++;
		} else {
			const count = char === '{' ? RegexGate.#matchAt(/\{(\d+)(,(\d*))?\}/y, value, cursor.at) : null;
			if (count === null) {
				return [1, 1, 1, false];
			}
			cursor.at += count[0].length;
			const min = Number(count[1]);
			const max = (count[3] ?? '') === '' ? null : Number(count[3]);
			// a large count backtracks like an unbounded one: read as one
			quantifier = count[2] === undefined ? [min, min, min] : [min, RegexGate.#isUnboundedMax(max) ? null : max, max];
		}
		const lazy = (value[cursor.at] ?? '') === '?';
		cursor.at += lazy ? 1 : 0;
		
		return [...quantifier, lazy];
	}
	
	/** one atom's byte set: a literal, `.`, an escape or a class; null for a zero-width escape (`\b`, `\B`) */
	static #parseAtom(value, cursor, ci) {
		const char = value[cursor.at];
		if (char === '.') {
			cursor.at++;
			
			// every byte but the newline: no `s` flag
			return RegexGate.#ALL ^ RegexGate.#setOf([10]);
		}
		if (char === '[') {
			return RegexGate.#fold(RegexGate.#parseClass(value, cursor), ci);
		}
		if (char === '\\') {
			const escape = value[cursor.at + 1] ?? '';
			if (escape === 'b' || escape === 'B') {
				cursor.at += 2;
				
				return null;
			}
			
			return RegexGate.#fold(RegexGate.#parseEscape(value, cursor), ci);
		}
		cursor.at++;
		
		return RegexGate.#fold(RegexGate.#setOf([char.charCodeAt(0)]), ci);
	}
	
	/**
	 * An escape at the cursor (the backslash) as its byte set; a shorthand
	 * class is ASCII as the dialect pins it: `\s` the six bytes PCRE reads
	 * without `u`, as the kernel writes it out before V8 compiles it
	 * (Kernel.pcreSpaces(): V8's own `\s` holds 0xA0 too)
	 */
	static #parseEscape(value, cursor) {
		const escape = value[cursor.at + 1] ?? '';
		cursor.at += 2;
		const all = RegexGate.#ALL;
		const digits = RegexGate.#setOf(RegexGate.#range(48, 57));
		const word = RegexGate.#setOf([...RegexGate.#range(48, 57), ...RegexGate.#range(65, 90), ...RegexGate.#range(97, 122), 95]);
		const space = RegexGate.#setOf([9, 10, 11, 12, 13, 32]);
		switch (escape) {
			case 'd': return digits;
			case 'D': return all ^ digits;
			case 'w': return word;
			case 'W': return all ^ word;
			case 's': return space;
			case 'S': return all ^ space;
			case 'n': return RegexGate.#setOf([10]);
			case 'r': return RegexGate.#setOf([13]);
			case 't': return RegexGate.#setOf([9]);
			case 'f': return RegexGate.#setOf([12]);
			case 'v': return RegexGate.#setOf([11]);
			case '0': return RegexGate.#setOf([0]);
			case 'x': {
				const hex = RegexGate.#matchAt(/[0-9A-Fa-f]{2}/y, value, cursor.at);
				if (hex === null) {
					return all;
				}
				cursor.at += 2;
				
				return RegexGate.#setOf([Number.parseInt(hex[0], 16)]);
			}
			case '': return all;
		}
		
		// an escaped punctuation mark is itself; any other letter is read as every byte rather than guessed at
		return /[A-Za-z0-9]/.test(escape) ? all : RegexGate.#setOf([escape.charCodeAt(0)]);
	}
	
	/**
	 * A class at the cursor (the `[`) as its byte set — negation, ranges,
	 * escapes and shorthands inside. A range with an escape at either end is
	 * read as every byte rather than guessed at, and so is a class holding an
	 * escape read as every byte (#parseEscape()), negated too; the cursor
	 * always lands past the `]`
	 */
	static #parseClass(value, cursor) {
		const all = RegexGate.#ALL;
		const n = value.length;
		let i = cursor.at + 1;
		const negated = (value[i] ?? '') === '^';
		if (negated) {
			i++;
		}
		let set = 0n;
		let odd = false;
		let first = true;
		// a `]` first in the class is a literal, not its end
		while (i < n && (value[i] !== ']' || first)) {
			first = false;
			if (value[i] === '\\') {
				const escape = {at: i};
				const member = RegexGate.#parseEscape(value, escape);
				// an escape read as every byte is a guess (`\b` is a backspace here): negated it would be no byte
				odd ||= member === all;
				set |= member;
				i = escape.at;
				// `\x00-\x1f`: a range from an escape
				if ((value[i] ?? '') === '-' && (value[i + 1] ?? ']') !== ']') {
					odd = true;
				}
				continue;
			}
			if ((value[i + 1] ?? '') === '-' && (value[i + 2] ?? ']') !== ']') {
				const low = value.charCodeAt(i);
				if (value[i + 2] === '\\') {
					odd = true;
					i += 2;
					continue;
				}
				const high = value.charCodeAt(i + 2);
				// a reversed range does not compile anyway; read as every byte
				set |= high < low ? all : RegexGate.#setOf(RegexGate.#range(low, high));
				i += 3;
				continue;
			}
			set |= RegexGate.#setOf([value.charCodeAt(i)]);
			i++;
		}
		cursor.at = i + 1;
		if (odd) {
			return all;
		}
		
		return negated ? all ^ set : set;
	}
	
	/** a group's bytes: everything any item in any branch could match */
	static #unionOf(branches) {
		let set = 0n;
		for (const sequence of branches) {
			for (const item of sequence) {
				if (item.type !== 'zero') {
					set |= item.set;
				}
			}
		}
		
		return set;
	}
	
	/** whether a group can match the empty string — one branch of nullable items is enough */
	static #nullableOf(branches) {
		return branches.some((sequence) => sequence.every((item) => item.type === 'zero' || item.nullable));
	}
	
	/** a set with both cases of every letter in it, when the rule folds case */
	static #fold(set, ci) {
		if (ci === false) {
			return set;
		}
		let folded = set;
		for (let byte = 65; byte <= 90; byte++) {
			const pair = RegexGate.#setOf([byte, byte + 32]);
			if (RegexGate.#intersects(set, pair)) {
				folded |= pair;
			}
		}
		
		return folded;
	}
	
	static #setOf(bytes) {
		let set = 0n;
		for (const byte of bytes) {
			set |= 1n << BigInt(byte & 0xFF);
		}
		
		return set;
	}
	
	static #range(low, high) {
		const bytes = [];
		for (let byte = low; byte <= high; byte++) {
			bytes.push(byte);
		}
		
		return bytes;
	}
}

/** the published ruleset as the kernel holds it — an unknown contract is stored, and unusable */
export class Ruleset {
	/** the rules current() last judged by: the seconds on the door's clock they hold for, and the ruleset */
	#judged = null;
	
	/**
	 * `rules` are the ones this kernel judges; `stored` the record's own, the door's rules as served, which
	 * toRecord() writes back and fromRecord() checks again on every read; `platforms` the names of the modules the
	 * ruleset was pulled with, sealed into the record: a kernel reads back only a record pulled with its own
	 * (fromRecord()), so kernels with different modules never share a store; `dropped` the ids of the rules the door
	 * served that this kernel left out — past RULES_MAX, ADDRESS_RULES_MAX or VPATCHES_MAX, or refused by its own checks (wellFormed(),
	 * reachesEverything()) — every one, in the door's order, sealed too: a read leaves them out again, and the next
	 * pull names the first DROPPED_MAX (Kernel.HEADER_DROPPED). The PHP twin stores only the rules it kept, so its
	 * record needs no more than the hundred it names. `signIn` the door's sign-in lists (signIn()); `stepped` the
	 * step backs this site wrote (steppedOf()); `skew` this host's clock minus the door's at the last full pull
	 * (skewOf()); `soonest` the soonest expiry of a rule this kernel can read, unix seconds, null for none; `offers`
	 * the refusals this site keeps for their browser session to confirm (offersOf(), Kernel's #offered()); `revision`
	 * the record's own count of writes: each write is the record it was built on plus one (after()), what
	 * Store.shared() orders its tiers by; `vouched` the browser sessions the host vouched for (vouchedOf(), Kernel's
	 * vouch()): only their refusals keep an offer
	 */
	constructor(rules, digest, fetchedAt, usable, project = '', version = '', threats = null, stored = rules, platforms = [], dropped = [],
		signIn = null, stepped = [], skew = 0, soonest = null, offers = [], revision = 0, vouched = [],
		limits = Ruleset.LIMITS) {
		/** the rules this kernel judges, of the door's (`stored`), in its order */
		this.rules = rules;
		this.digest = digest;
		this.fetchedAt = fetchedAt;
		this.usable = usable;
		this.project = project;
		this.version = version;
		this.threats = threats;
		this.stored = stored;
		this.platforms = platforms;
		this.dropped = dropped;
		this.signIn = signIn;
		this.stepped = stepped;
		this.skew = skew;
		this.soonest = soonest;
		this.offers = offers;
		this.revision = revision;
		this.vouched = vouched;
		/** what its `limits` section lowers (limitsOf()): the shipped ones (LIMITS) where it lowers none */
		this.limits = limits;
	}
	
	/**
	 * What takes a refused record's place in the store (Kernel.pull()): unusable, without a digest, fetched now — so the
	 * interval and the lock apply until the door answers, and every request passes with `refused store` (isRefused())
	 */
	static refused(now, platforms) {
		return new Ruleset([], '', now, false, '', '', null, [], platforms);
	}
	
	/** the stand-in for a refused record: the one unusable ruleset without a digest, so no 304 is asked for it or renews it */
	isRefused() {
		return this.usable === false && this.digest === '';
	}
	
	/**
	 * the ids of the stored rules `rules` leaves out, every one, in the door's order: the record keeps them all, as a read
	 * leaves out what is named and checks nothing again — the header and the log name DROPPED_MAX of them
	 */
	static droppedOf(stored, rules) {
		const kept = new Set(rules);
		
		return stored.filter((rule) => kept.has(rule) === false && Number.isInteger(rule?.id)).map((rule) => rule.id);
	}
	
	static KIND_THREAT = 'threat';
	static THREAT_RULE = 0;
	static THREATS_MAX = 5000;
	/**
	 * A person's block has a number of its own, above every rule's id and of ten digits at most: the threat section's
	 * `ids` names it for the address, THREAT_IDS_MAX of them at most, and a request from that address is counted under it
	 * beside THREAT_RULE (Kernel's count()), so codesafe says of each block how often it refused. A pull that names
	 * `threat-ids` is sent them
	 */
	static THREAT_ID_MIN = 4000000000;
	static THREAT_ID_MAX = 9999999999;
	static THREAT_IDS_MAX = 200;
	static PASSES_MAX = 20;
	static PASS_MAX = 100;
	/**
	 * The most match and rate rules a kernel keeps, and the most virtual
	 * patches — the door's own caps per project (kept()). A match or rate
	 * rule costs a request about a microsecond here, so 100 stay near a tenth
	 * of a millisecond. A pull names the number (RULES_WORD in Kernel.KINDS);
	 * a door serves a kernel that names none 25
	 */
	static RULES_MAX = 100;
	/** what the number follows in a pull's kinds: `rules-100` */
	static RULES_WORD = 'rules-';
	static VPATCHES_MAX = 100;
	/**
	 * the most match rules on one address (isAddress()) a kernel keeps beside them: each costs one comparison a
	 * request, and a pull that names `address-rules` is sent them apart from the RULES_MAX
	 */
	static ADDRESS_RULES_MAX = 200;
	/** the ids of rules a pull left out (dropped) the next pull's header and the log name at most */
	static DROPPED_MAX = 100;
	/** the step backs a record keeps at most: one per virtual patch a kernel keeps */
	static STEPPED_MAX = 100;
	/** the sign-in form's field names a ruleset keeps at most, and the bytes of each */
	static FIELDS_MAX = 20;
	static FIELD_MAX = 100;
	/** the bytes of a capability a trial may name */
	static CAN_MAX = 100;
	/** the offers a record keeps at most (Kernel's #offered()): past it the oldest of the session holding the most leaves (withOffer()) */
	static OFFERS_MAX = 20;
	/** the offers one browser session keeps at most, within OFFERS_MAX: past it its own oldest leaves */
	static OFFERS_PER_SESSION = 3;
	/** the seconds after a session's offer in which it keeps no other: a person does not trip rules faster */
	static OFFER_GAP = 10;
	/** the seconds an offer holds, on the kernel's clock */
	static OFFER_LIFE = 3600;
	/** the seconds a step back lives from its `since`, on the kernel's clock: the first pull past them drops it */
	static STEP_LIFE = 2592000;
	/**
	 * the limits a ruleset's `limits` section may lower (limitsOf()), as this kernel ships them: Kernel.REFUSE_UNREAD's
	 * UNREAD_MATCH and UNREAD_UPLOAD, WORK_BUDGET, the WordPress module's BATCH_MAX, RAW_CAP and JSON_CAP
	 */
	static LIMITS = Object.freeze({unread_match: true, unread_upload: true, work_budget: WORK_BUDGET, batch_max: 1000,
		raw_cap: RAW_CAP, json_cap: JSON_CAP, hold: false, hold_wait: 1500, hold_minute: 6});
	/**
	 * the least a section may set each to: past every honest request's work count under the production rules;
	 * WordPress's own batch limit (rest_get_max_batch_size()); the PHP twin's FORM_CAP, which every parsed reading
	 * keeps whole; JSON_UNCOUNTED_MAX, within which any document is decoded
	 */
	static LIMIT_FLOORS = Object.freeze({work_budget: 262144, batch_max: 25, raw_cap: 1048576,
		json_cap: JSON_UNCOUNTED_MAX, hold_wait: 100, hold_minute: 1});
	/**
	 * the browser sessions a record keeps vouched for at most (Kernel's vouch()): past it the one vouched for longest ago
	 * leaves. Only a vouched session's refusal keeps an offer: the token of a browser session is the host's word, and a
	 * scan that forges one per request must never write the record
	 */
	static VOUCHED_MAX = 50;
	/** the seconds a vouch holds, on the kernel's clock */
	static VOUCH_LIFE = 43200;
	/** the seconds after a vouch in which the same session's vouch writes nothing */
	static VOUCH_AGAIN = 3600;
	/** the bytes of a refused request's method and path an offer keeps, before each byte outside printable ASCII is written %XX */
	static OFFER_METHOD_MAX = 16;
	static OFFER_PATH_MAX = 200;
	/** the names of the fields a refusing rule read an offer keeps at most (Kernel's #matchedOf()), and the bytes of each before it is escaped */
	static OFFER_FIELDS = 3;
	static OFFER_NAME_MAX = 100;
	/** the highest revision a record carries: JavaScript's largest exact integer, which both kernels read alike */
	static REVISION_MAX = Number.MAX_SAFE_INTEGER;
	/** the largest `at` a trial names, either way: JavaScript's largest exact integer, which both kernels read alike */
	static AT_MAX = Number.MAX_SAFE_INTEGER;
	/**
	 * the clock difference to the door a kernel corrects its expiries by at most, either way: a larger one is no clock
	 * that drifted but an answer that is not fresh, and reads as none
	 */
	static SKEW_MAX = 86400;
	/**
	 * An ordinary visitor's request as a match rule's field reads it: the
	 * home page, a current browser, no body. A match rule that holds on it
	 * would refuse everyone (reachesEverything())
	 */
	static ORDINARY = {uri: '/', ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36', body: ''};
	/** the widest address range a match rule may name: a /8 of IPv4, a /32 of IPv6 */
	static CIDR_V4_MIN = 8;
	static CIDR_V6_MIN = 32;
	
	/**
	 * The door's threat section, checked as PHP checks it: a mode off the
	 * list, at most PASSES_MAX pass paths (`/…`, under PASS_MAX bytes) of
	 * each kind — `pass` (a path ending) and `pass_exact` (a whole path, or
	 * `/folder/*` for every path below a folder), the second kept only when
	 * one is left — at most THREATS_MAX addresses
	 * in canonical form as a lookup object, and `ids`, the numbers of a
	 * person's blocks by address (isBlockId()), for the addresses kept and
	 * THREAT_IDS_MAX at most, left out when none is; null when there is none
	 */
	static threats(section) {
		if (!section || typeof section !== 'object' || Array.isArray(section) || [MODE_OBSERVE, MODE_BLOCK, MODE_PROVEN].includes(section.mode) === false
			|| Array.isArray(section.addresses) === false) {
			return null;
		}
		const [pass, exact] = ['pass', 'pass_exact'].map((kind) => {
			const kept = [];
			for (const path of Array.isArray(section[kind]) ? section[kind] : []) {
				if (typeof path === 'string' && path.startsWith('/') && Buffer.byteLength(path) <= Ruleset.PASS_MAX && kept.length < Ruleset.PASSES_MAX) {
					kept.push(path);
				}
			}
			
			return kept;
		});
		const addresses = {};
		let count = 0;
		for (const address of section.addresses) {
			const canonical = typeof address === 'string' ? Ruleset.canonical(address) : '';
			if (canonical !== '' && addresses[canonical] === undefined) {
				addresses[canonical] = 1;
				count++;
			}
			if (count >= Ruleset.THREATS_MAX) {
				break;
			}
		}
		
		const ids = {};
		let numbered = 0;
		const named = section.ids !== null && typeof section.ids === 'object' && Array.isArray(section.ids) === false ? section.ids : {};
		for (const [address, id] of Object.entries(named)) {
			if (numbered >= Ruleset.THREAT_IDS_MAX) {
				break;
			}
			const canonical = Ruleset.canonical(address);
			if (canonical !== '' && addresses[canonical] !== undefined && ids[canonical] === undefined && Ruleset.isBlockId(id)) {
				ids[canonical] = id;
				numbered++;
			}
		}
		
		// `pass_exact` only where an exact path is kept, `ids` only where a block is numbered: a section without them keeps its shape
		return {mode: section.mode, pass, ...(exact.length > 0 ? {pass_exact: exact} : {}), addresses, ...(numbered > 0 ? {ids} : {})};
	}
	
	/** whether a value is the number of a person's block: an integer above every rule's id, of ten digits at most */
	static isBlockId(id) {
		return Number.isSafeInteger(id) && id > Ruleset.THREAT_ID_MIN && id <= Ruleset.THREAT_ID_MAX;
	}
	
	/** an address in the form PHP's inet_ntop(inet_pton()) writes — the `::ffff:` form unwrapped first, v6 per RFC 5952; '' when it is none */
	static canonical(address) {
		// PHP's trim(): a no-break space stays, so an address with one is none
		const text = phpTrim(String(address ?? ''));
		const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(text);
		const bare = mapped ? mapped[1] : text;
		if (isIPv4(bare)) {
			return bare;
		}
		// a zone id (fe80::1%eth0) is no address a list can name
		if (isIPv6(bare) === false || bare.includes('%')) {
			return '';
		}
		try {
			// the URL parser writes a v6 host compressed and lowercase; the slice drops the brackets
			return new URL(`http://[${bare}]/`).hostname.slice(1, -1);
		} catch {
			return '';
		}
	}
	
	/** a version is the door's sha256, lowercase hex */
	static isVersion(version) {
		return typeof version === 'string' && /^[0-9a-f]{64}$/.test(version);
	}
	
	/**
	 * A rule's trial as the door serves it on a block the machine set: `at`, the second that decision was made — an
	 * integer within AT_MAX either way — and `can`, the capability that may step it back on the site, where it names
	 * one; null for a rule without one this kernel reads, which is judged as a person's block — the PHP twin's
	 */
	static trialOf(rule) {
		const trial = rule?.trial;
		// a number the door wrote with a fraction or an exponent is text here (decode()) and a float in PHP: no trial in either
		if (trial === null || typeof trial !== 'object' || Array.isArray(trial) || Number.isInteger(trial.at) === false || Math.abs(trial.at) > Ruleset.AT_MAX) {
			return null;
		}
		const can = trial.can;
		
		return {at: trial.at, ...(typeof can === 'string' && can !== '' && Buffer.byteLength(can, 'utf8') <= Ruleset.CAN_MAX ? {can} : {})};
	}
	
	/**
	 * The door's sign-in lists, checked: `pass` and `pass_exact` as the threat section's (threats()), `fields` at most
	 * FIELDS_MAX names of at most FIELD_MAX bytes; null when there is none
	 */
	/**
	 * The door's `limits` section, read key by key: a JSON integer from its floor (LIMIT_FLOORS) to the shipped value
	 * (LIMITS) is taken, anything else gives the shipped value; `unread_match` and `unread_upload` false clear their
	 * place, anything else keeps it; other keys are left out — the PHP twin's limitsOf()
	 */
	static limitsOf(section) {
		const limits = {...Ruleset.LIMITS};
		for (const [key, floor] of Object.entries(Ruleset.LIMIT_FLOORS)) {
			const value = section?.[key];
			limits[key] = Number.isInteger(value) && value >= floor && value <= limits[key] ? value : limits[key];
		}
		limits.unread_match = section?.unread_match !== false;
		limits.unread_upload = section?.unread_upload !== false;
		// on only by the word itself: anything else leaves the site asking nobody
		limits.hold = section?.hold === true;
		
		return limits;
	}
	
	static signIn(section) {
		if (section === null || typeof section !== 'object' || Array.isArray(section)) {
			return null;
		}
		const [pass, exact] = ['pass', 'pass_exact'].map((kind) => {
			const kept = [];
			for (const path of Array.isArray(section[kind]) ? section[kind] : []) {
				if (typeof path === 'string' && path.startsWith('/') && Buffer.byteLength(path) <= Ruleset.PASS_MAX && kept.length < Ruleset.PASSES_MAX) {
					kept.push(path);
				}
			}
			
			return kept;
		});
		const fields = [];
		for (const name of Array.isArray(section.fields) ? section.fields : []) {
			if (typeof name === 'string' && name !== '' && Buffer.byteLength(name) <= Ruleset.FIELD_MAX && fields.length < Ruleset.FIELDS_MAX) {
				fields.push(name);
			}
		}
		
		return {pass, ...(exact.length > 0 ? {pass_exact: exact} : {}), fields};
	}
	
	/** a record's step backs, each {rule, at, since} with integers, at most STEPPED_MAX: anything else is left out */
	static steppedOf(list) {
		const kept = [];
		for (const entry of Array.isArray(list) ? list : []) {
			if (entry !== null && typeof entry === 'object' && Number.isInteger(entry.rule) && Number.isInteger(entry.at) && Number.isInteger(entry.since)
				&& kept.length < Ruleset.STEPPED_MAX) {
				kept.push({rule: entry.rule, at: entry.at, since: entry.since});
			}
		}
		
		return kept;
	}
	
	/**
	 * A record's offers, each {rule, at, who, method, path, query, body, matched, from, ts} as Kernel's #offered() writes
	 * one — integers, `who` a sha256 in hex, the method, the path and `from` (or null) text within their caps, `query` and
	 * `body` booleans, `matched` a list of names (namesWellFormed()) — at most OFFERS_MAX: anything else is left out — the
	 * PHP twin's offersOf()
	 */
	static offersOf(list) {
		const kept = [];
		for (const offer of Array.isArray(list) ? list : []) {
			// an escaped byte takes three
			if (offer !== null && typeof offer === 'object' && Number.isInteger(offer.rule) && Number.isInteger(offer.at) && Number.isInteger(offer.ts)
				&& typeof offer.who === 'string' && /^[0-9a-f]{64}$/.test(offer.who)
				&& typeof offer.method === 'string' && Buffer.byteLength(offer.method, 'utf8') <= 3 * Ruleset.OFFER_METHOD_MAX
				&& typeof offer.path === 'string' && Buffer.byteLength(offer.path, 'utf8') <= 3 * Ruleset.OFFER_PATH_MAX && typeof offer.query === 'boolean'
				&& typeof offer.body === 'boolean' && Ruleset.namesWellFormed(offer.matched)
				&& (offer.from === null || (typeof offer.from === 'string' && Buffer.byteLength(offer.from, 'utf8') <= 3 * Ruleset.OFFER_PATH_MAX))
				&& kept.length < Ruleset.OFFERS_MAX) {
				kept.push({rule: offer.rule, at: offer.at, who: offer.who, method: offer.method, path: offer.path, query: offer.query, body: offer.body,
					matched: [...offer.matched], from: offer.from, ts: offer.ts});
			}
		}
		
		return kept;
	}
	
	/** whether an offer's `matched` is a list of at most OFFER_FIELDS names as Kernel's #matchedOf() writes them: text within OFFER_NAME_MAX escaped — the PHP twin's */
	static namesWellFormed(names) {
		// an escaped byte takes three
		return Array.isArray(names) && names.length <= Ruleset.OFFER_FIELDS
			&& names.every((name) => typeof name === 'string' && Buffer.byteLength(name, 'utf8') <= 3 * Ruleset.OFFER_NAME_MAX);
	}
	
	/**
	 * A record's vouches, each {who, ts} as Kernel's vouch() writes one — `who` a sha256 in hex, `ts` an integer — at
	 * most VOUCHED_MAX: anything else is left out — the PHP twin's vouchedOf()
	 */
	static vouchedOf(list) {
		const kept = [];
		for (const entry of Array.isArray(list) ? list : []) {
			if (entry !== null && typeof entry === 'object' && typeof entry.who === 'string' && /^[0-9a-f]{64}$/.test(entry.who) && Number.isInteger(entry.ts)
				&& kept.length < Ruleset.VOUCHED_MAX) {
				kept.push({who: entry.who, ts: entry.ts});
			}
		}
		
		return kept;
	}
	
	/**
	 * The door's answer as JSON, read as the PHP twin's json_decode() reads a trial's `at`: a number written with a
	 * fraction or an exponent (`1.7e9`, `1700000000.0`) is a float there, which no trial's `at` is, so here it is kept
	 * as its text (trialOf() reads neither). Found in the text itself, on every Node version: each string is passed over
	 * whole, so a number inside one is never touched, and a number after a key that reads `at` — `\u` escapes decoded —
	 * is written as a string before JSON.parse() reads it. Only an answer that can hold one is scanned: a key spelled
	 * `at` before such a number, or any `\u` escape, which could spell it. Throws as JSON.parse() does
	 */
	static decode(text) {
		if (/"at"\s*:\s*-?\d+[.eE]/.test(text) === false && /\\u/.test(text) === false) {
			return JSON.parse(text);
		}
		
		return JSON.parse(text.replace(/"(?:[^"\\]|\\[^])*"(?:(\s*:\s*)(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?))?/g, (whole, colon, number) =>
			number !== undefined && /[.eE]/.test(number) && JSON.parse(whole.slice(0, whole.length - colon.length - number.length)) === 'at'
				? `${whole.slice(0, whole.length - number.length)}"${number}"` : whole));
	}
	
	/** a record's revision: an integer from 0 to REVISION_MAX, else 0 — a record from before the field too */
	static revisionOf(record) {
		const revision = record?.revision;
		
		return Number.isInteger(revision) && revision >= 0 && revision <= Ruleset.REVISION_MAX ? revision : 0;
	}
	
	/** a rule's expires_at as unix seconds: the door's UTC `Y-m-d H:i:s`; null for none and for one this kernel cannot read (before 1970 too) */
	static expiryOf(expires) {
		const at = typeof expires === 'string' ? /^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})$/.exec(expires) : null;
		
		return at === null ? null : Ruleset.#epochOf(Number(at[1]), Number(at[2]), Number(at[3]), Number(at[4]), Number(at[5]), Number(at[6]));
	}
	
	/**
	 * A UTC date and time as unix seconds; null before 1970, which PHP and JavaScript read apart (a year below 100 is
	 * 19xx or 20xx to gmmktime() and 19xx to Date.UTC()), so both kernels read it as no date — the PHP twin's epochOf()
	 */
	static #epochOf(year, month, day, hour, minute, second) {
		return year < 1970 ? null : Date.UTC(year, month - 1, day, hour, minute, second) / 1000;
	}
	
	/** the soonest expiry among these rules that this kernel can read; null when none has one */
	static soonestOf(rules) {
		let soonest = null;
		for (const rule of rules) {
			const expiry = Ruleset.expiryOf(rule?.expires_at ?? null);
			if (expiry !== null && (soonest === null || expiry < soonest)) {
				soonest = expiry;
			}
		}
		
		return soonest;
	}
	
	/**
	 * This host's clock minus the door's when it answered (`generated_at`, ISO 8601 with its offset), at the second
	 * the answer was fetched: what every expiry is read against (current()). 0 for an answer without a time this
	 * kernel reads, and for one past SKEW_MAX either way
	 */
	static skewOf(generated, fetchedAt) {
		const at = typeof generated === 'string' ? /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|([+-])(\d{2}):(\d{2}))$/.exec(generated) : null;
		if (at === null) {
			return 0;
		}
		const generatedAt = Ruleset.#epochOf(Number(at[1]), Number(at[2]), Number(at[3]), Number(at[4]), Number(at[5]), Number(at[6]));
		if (generatedAt === null) {
			return 0;
		}
		const offset = at[7] === 'Z' ? 0 : (at[8] === '-' ? -1 : 1) * (Number(at[9]) * 3600 + Number(at[10]) * 60);
		const skew = fetchedAt - (generatedAt - offset);
		
		return Math.abs(skew) > Ruleset.SKEW_MAX ? 0 : skew;
	}
	
	/**
	 * The door's payload, checked — the digest is the door's (X-Shield-Sha256) or the sha256 of the rules as PHP
	 * encodes them; the version its X-Shield-Version. A rule in the words of a platform module not given is left out of
	 * what it judges, never of what it stores, which fromRecord() checks again on every read; the modules' names are
	 * sealed into the record, so only a kernel with the same modules reads it back
	 */
	static fromPayload(payload, fetchedAt, digest = '', version = '', platforms = []) {
		const usable = payload?.contract === CONTRACT && payload?.dialect === DIALECT && Array.isArray(payload?.rules);
		const rules = usable ? Ruleset.kept(payload.rules, platforms, true) : [];
		// no digest from the door: the rules, threats, sign-in lists and limits as sent, hashed as PHP's kernel does
		if (/^[0-9a-f]{64}$/.test(digest) === false) {
			digest = createHash('sha256').update(JSON.stringify(Array.isArray(payload?.rules) ? payload.rules : [])
				+ (payload?.threats !== undefined && payload?.threats !== null ? JSON.stringify(payload.threats) : '')
				+ (payload?.sign_in !== undefined && payload?.sign_in !== null ? JSON.stringify(payload.sign_in) : '')
				+ ((payload?.limits ?? null) !== null ? JSON.stringify(payload.limits) : ''), 'utf8').digest('hex');
		}
		
		// stored as the door sent them, since fromRecord() checks each again on read; the PHP twin checks the seal alone, so it stores only the kept
		return new Ruleset(rules, digest, fetchedAt, usable, typeof payload?.project === 'string' ? payload.project : '',
			Ruleset.isVersion(version) ? version : '', usable ? Ruleset.threats(payload?.threats) : null, usable ? payload.rules : [],
			platformsOf(platforms).map((platform) => platform.name()), usable ? Ruleset.droppedOf(payload.rules, rules) : [],
			usable ? Ruleset.signIn(payload?.sign_in) : null, [], Ruleset.skewOf(payload?.generated_at, fetchedAt), Ruleset.soonestOf(rules),
			[], 0, [], Ruleset.limitsOf(payload?.limits));
	}
	
	/**
	 * A stored record, held to what a fresh pull is held to: sealed under
	 * this key (seal()), usable only for this contract and dialect, and
	 * every rule wellFormed(). The file is written by a process of this
	 * host, yet it sits on a disk (possibly a shared one, such as
	 * os.tmpdir()) and outlives the copy of this file that wrote it; a
	 * record not sealed under the key — planted by another writer, changed
	 * after the write, an earlier kernel's — or pulled by another kernel (of
	 * another contract or dialect, or with other platform modules than this
	 * kernel's, whose rules it would have kept differently) is no record, so
	 * the request passes and the next pull asks for the whole ruleset, never
	 * with the record's digest; an empty key reads no store at all. A rule
	 * that fails is dropped here, never handed to judge(), where a rate rule
	 * without its `rate` would throw, and so pass, on every request. The
	 * platforms are the kernel's: a rule kept at the pull in a module's words
	 * is read back with that module, and a rule the pull left out (`dropped`,
	 * a match rule that would refuse every visitor among them) is left out
	 * again — a record from before the field asks reachesEverything() of each
	 * once more, and so does a record another kernel version wrote (one
	 * without `limits`): what that kernel left out is not this one's to leave
	 * out, so every rule it stored is held to this kernel's checks, as the PHP
	 * twin's regated() holds them. The record itself is kept as it was written
	 * (`stored`), as the PHP twin keeps it: a 304 writes it back whole
	 */
	static fromRecord(record, key, platforms = []) {
		if (Ruleset.sealHolds(record, key) === false) {
			return null;
		}
		// the writing kernel's own contract, dialect and modules, so a record it derived under other rules never comes back as this kernel's
		const pulledWith = Array.isArray(record.platforms) && record.platforms.every((name) => typeof name === 'string') ? [...record.platforms].sort() : null;
		if (record.contract !== CONTRACT || record.dialect !== DIALECT || pulledWith === null
			|| JSON.stringify(pulledWith) !== JSON.stringify(platformsOf(platforms).map((platform) => platform.name()).sort())) {
			return null;
		}
		const usable = record.usable === true;
		// a fetched_at ahead of the clock (the clock ran ahead at the write) reads as now: the pull would skip the record for as long as it lies ahead, and the ceiling would never lift it
		const fetchedAt = Math.min(record.fetched_at, Math.floor(Store.clock() / 1000));
		
		// a record without `limits` is another kernel version's (1.0.3's): the rules it names left out are judged by this
		// kernel's own checks at once, not when the next pull comes
		const own = Object.hasOwn(record, 'limits');
		const dropped = own && Array.isArray(record.dropped) ? record.dropped.filter((id) => Number.isInteger(id)) : null;
		const left = new Set(dropped ?? []);
		const rules = usable ? Ruleset.kept(record.rules.filter((rule) => left.has(rule?.id) === false), platforms, dropped === null) : [];
		
		// another kernel version's digest is not offered, so the next pull is answered whole
		const digest = typeof record.sha256 === 'string' && own ? record.sha256 : '';
		// the threats are read only once usable is checked, so an unusable record keeps them too; a record from before the
		// sign-in lists, the step backs, the skew and the soonest expiry has none of the first three, and its expiries read now
		return new Ruleset(rules, digest,
			fetchedAt, usable, typeof record.project === 'string' ? record.project : '', Ruleset.isVersion(record.version) ? record.version : '',
			record.threats && typeof record.threats.addresses === 'object' ? record.threats : null, record.rules, record.platforms,
			dropped ?? Ruleset.droppedOf(record.rules, rules), Ruleset.signIn(record.sign_in), Ruleset.steppedOf(record.stepped),
			Number.isInteger(record.skew) && Math.abs(record.skew) <= Ruleset.SKEW_MAX ? record.skew : 0,
			Object.hasOwn(record, 'soonest') ? (Number.isInteger(record.soonest) ? record.soonest : null) : Ruleset.soonestOf(rules),
			// a record from before the offers, the revision and the vouches has none of them
			Ruleset.offersOf(record.offers), Ruleset.revisionOf(record), Ruleset.vouchedOf(record.vouched),
			// read again as the pull read them; a record from before the section has the shipped ones
			Ruleset.limitsOf(record.limits));
	}
	
	/** what the store keeps, sealed under the project key (seal()) */
	toRecord(key) {
		const record = {
			contract: CONTRACT,
			dialect: DIALECT,
			project: this.project,
			fetched_at: this.fetchedAt,
			sha256: this.digest,
			version: this.version,
			platforms: this.platforms,
			threats: this.threats,
			usable: this.usable,
			dropped: this.dropped,
			sign_in: this.signIn,
			limits: this.limits,
			stepped: this.stepped,
			offers: this.offers,
			vouched: this.vouched,
			skew: this.skew,
			soonest: this.soonest,
			revision: this.revision,
			rules: this.stored,
		};
		record.seal = Ruleset.seal(record, key);
		
		return record;
	}
	
	/**
	 * A record's seal: an HMAC-SHA256 under the project key over every other
	 * field as JSON. The store can be written by more than this kernel, and
	 * the key is the one secret such a writer lacks: only a record a holder
	 * of the key wrote, and nobody changed since, is read back
	 * (fromRecord()). The bytes are this kernel's own encoding, so the check
	 * is exact wherever the record was kept
	 */
	static seal(record, key) {
		const rest = {...record};
		delete rest.seal;
		
		return createHmac('sha256', key).update(JSON.stringify(rest), 'utf8').digest('hex');
	}
	
	/**
	 * Whether `record` is a record a holder of `key` wrote and nobody changed since: rules, an integer fetched_at and a
	 * seal (seal()) that holds — whatever contract, dialect and modules it names (fromRecord() asks those of this
	 * kernel). False for an empty key — the PHP twin's sealHolds()
	 */
	static sealHolds(record, key) {
		if (typeof key !== 'string' || key === '' || !record || typeof record !== 'object' || Array.isArray(record.rules) === false
			|| Number.isInteger(record.fetched_at) === false || typeof record.seal !== 'string') {
			return false;
		}
		// compared in constant time, which asks for equal lengths first
		const expected = Buffer.from(Ruleset.seal(record, key), 'utf8');
		const given = Buffer.from(record.seal, 'utf8');
		
		return expected.length === given.length && timingSafeEqual(expected, given);
	}
	
	/**
	 * renewed by a 304 — with the version it said, when it said one; the stored rules go back as they were. The skew
	 * stays the one its 200 measured: the Date header of a 304 is the one clock a proxy in front of the door changes
	 * without touching the body
	 */
	withFetchedAt(fetchedAt, version = '') {
		return new Ruleset(this.rules, this.digest, fetchedAt, this.usable, this.project, Ruleset.isVersion(version) ? version : this.version, this.threats,
			this.stored, this.platforms, this.dropped, this.signIn, this.stepped, this.skew, this.soonest, this.offers, this.revision, this.vouched,
			this.limits);
	}
	
	/**
	 * The rules as judged at `now`: this ruleset itself while no expiry this kernel reads has passed and no step back is
	 * stored — one comparison a request. Else without the rules past their expiry, read against the door's clock
	 * (`now` - skew; one it cannot read stands), and with every rule this site stepped back (stepped) served to observe,
	 * `stepped` naming its trial's second: an entry holds only while the rule carries a trial of the same `at`, so a
	 * person's block and a new decision of the machine are never stepped back by it. Judged, never stored: toRecord()
	 * writes the rules as the door served them
	 */
	current(now) {
		// the second on the door's clock
		const at = now - this.skew;
		const expiring = this.soonest !== null && at >= this.soonest;
		if (expiring === false && this.stepped.length === 0) {
			return this;
		}
		// the rules as last judged, while no expiry lies between that second and this one
		if (this.#judged !== null && at >= this.#judged.from && at < this.#judged.until) {
			return this.#judged.ruleset;
		}
		const steps = new Map(this.stepped.map((entry) => [entry.rule, entry.at]));
		const rules = [];
		let from = -Infinity;
		// before the soonest expiry no rule's expiry is read: only the rules stepped back change, until then
		let until = expiring ? Infinity : this.soonest ?? Infinity;
		for (const rule of this.rules) {
			const expiry = expiring ? Ruleset.expiryOf(rule.expires_at ?? null) : null;
			if (expiry !== null && at >= expiry) {
				from = Math.max(from, expiry);
				continue;
			}
			until = expiry === null ? until : Math.min(until, expiry);
			const trial = steps.has(rule.id) ? Ruleset.trialOf(rule)?.at : undefined;
			rules.push(trial !== undefined && steps.get(rule.id) === trial ? {...rule, mode: MODE_OBSERVE, stepped: trial} : rule);
		}
		const ruleset = new Ruleset(rules, this.digest, this.fetchedAt, this.usable, this.project, this.version, this.threats, this.stored, this.platforms,
			this.dropped, this.signIn, this.stepped, this.skew, this.soonest, this.offers, this.revision, this.vouched,
			this.limits);
		this.#judged = {from, until, ruleset};
		
		return ruleset;
	}
	
	/**
	 * This ruleset with a step back of each of these rules stored (Kernel's stepBack()) at `now`: only of a rule it
	 * holds with a trial of the same `at`, one entry per rule, at most STEPPED_MAX; itself where nothing is added
	 */
	withSteps(rules, now) {
		let stepped = this.stepped;
		for (const rule of rules) {
			const at = Ruleset.trialOf(rule)?.at;
			const held = this.rules.find((one) => one.id === rule.id);
			if (at === undefined || held === undefined || Ruleset.trialOf(held)?.at !== at || stepped.some((entry) => entry.rule === rule.id && entry.at === at)) {
				continue;
			}
			// a new decision of the machine replaces the entry for the one before it
			const others = stepped.filter((entry) => entry.rule !== rule.id);
			if (others.length < Ruleset.STEPPED_MAX) {
				stepped = [...others, {rule: rule.id, at, since: now}];
			}
		}
		if (stepped === this.stepped) {
			return this;
		}
		
		return new Ruleset(this.rules, this.digest, this.fetchedAt, this.usable, this.project, this.version, this.threats, this.stored, this.platforms,
			this.dropped, this.signIn, stepped, this.skew, this.soonest, this.offers, this.revision, this.vouched,
			this.limits);
	}
	
	/**
	 * A pulled ruleset with the step backs, the offers and the vouches of the record before it that still hold: a step
	 * back while the rule is served again to block, with a trial of the same `at` — a step back lives STEP_LIFE from
	 * its `since`, and one as far ahead of the clock ends too; an offer as offerHolds() reads it at `now` on these
	 * rules; a vouch while it lives (vouchedHeld()), whatever the rules. A rule served to observe, no longer served,
	 * or under a new decision of the machine loses its step back and its offers
	 */
	carrying(before, now) {
		// a step back ends STEP_LIFE from its `since`: one confirmation does not switch a block off for good
		const held = (before?.stepped ?? []).filter((entry) => this.rules.some((rule) => rule.id === entry.rule && Ruleset.blocks(rule.mode)
			&& Ruleset.trialOf(rule)?.at === entry.at) && Math.abs(now - entry.since) < Ruleset.STEP_LIFE);
		// the offers read against the step backs carried: an offer of a rule stepped back holds nothing
		const carried = new Ruleset(this.rules, this.digest, this.fetchedAt, this.usable, this.project, this.version, this.threats, this.stored,
			this.platforms, this.dropped, this.signIn, held, this.skew, this.soonest, before?.offers ?? [], this.revision, this.vouched);
		
		return new Ruleset(this.rules, this.digest, this.fetchedAt, this.usable, this.project, this.version, this.threats, this.stored, this.platforms,
			this.dropped, this.signIn, held, this.skew, this.soonest, carried.offersHeld(now), this.revision, before?.vouchedHeld(now) ?? [],
			this.limits);
	}
	
	/**
	 * Whether this record is an older one than `held`, both sealed under the same key: fewer writes and pulled no later
	 * — a copy put back into the file, which never replaces what a kernel judges by. A record pulled later with fewer
	 * writes is a store begun again (its file wiped), and newer — the PHP twin's olderThan()
	 */
	olderThan(held) {
		return this.revision < held.revision && this.fetchedAt <= held.fetchedAt;
	}
	
	/** this ruleset as the write after a record of revision `revision`: one past the higher of the two, at most REVISION_MAX */
	after(revision) {
		return new Ruleset(this.rules, this.digest, this.fetchedAt, this.usable, this.project, this.version, this.threats, this.stored, this.platforms,
			this.dropped, this.signIn, this.stepped, this.skew, this.soonest, this.offers, Math.min(Ruleset.REVISION_MAX, Math.max(this.revision, revision) + 1),
			this.vouched,
			this.limits);
	}
	
	/** the rule of this id the ruleset holds as served; null for none */
	ruleOf(id) {
		return this.rules.find((rule) => rule.id === id) ?? null;
	}
	
	/**
	 * Whether an offer holds at `now` on the kernel's clock: written no later than `now` and less than OFFER_LIFE before,
	 * of a rule this ruleset serves as a block under a trial of the same `at` that names a capability, not past its
	 * expiry (on the door's clock, as current() reads one) and not stepped back — the PHP twin's offerHolds()
	 */
	offerHolds(offer, now) {
		// an offer ahead of the clock is no offer: the clock was set back, or it was never this kernel's
		if (offer.ts > now || now - offer.ts >= Ruleset.OFFER_LIFE) {
			return false;
		}
		const rule = this.ruleOf(offer.rule);
		const trial = Ruleset.trialOf(rule);
		const expiry = Ruleset.expiryOf(rule?.expires_at ?? null);
		
		return rule !== null && Ruleset.blocks(rule.mode ?? '') && trial?.at === offer.at && trial.can !== undefined
			&& (expiry === null || now - this.skew < expiry)
			&& this.stepped.some((entry) => entry.rule === offer.rule && entry.at === offer.at) === false;
	}
	
	/** the offers that hold at `now` (offerHolds()), in their order */
	offersHeld(now) {
		return this.offers.filter((offer) => this.offerHolds(offer, now));
	}
	
	/**
	 * This ruleset with `offer` kept (Kernel's #offered()): only one that holds, of a browser session vouched for
	 * (vouches()), never a second of its rule and session, nor a second of its session within OFFER_GAP; the offers that
	 * no longer hold are left out. Past OFFERS_PER_SESSION the session's own oldest leaves; past OFFERS_MAX the oldest of
	 * the session holding the most (the one whose oldest is oldest among equals), never another session's only offer —
	 * where every session holds one, nothing is added. One session never pushes out everyone else's. Itself where
	 * nothing is added — the PHP twin's withOffer()
	 */
	withOffer(offer, now) {
		const held = this.offersHeld(now);
		if (this.offerHolds(offer, now) === false || this.vouches(offer.who, now) === false) {
			return this;
		}
		// each session's held offers, in the order of its oldest
		const counts = new Map();
		for (const one of held) {
			// a repeat refreshes nothing, and a person does not trip rules faster than one a gap
			if (one.who === offer.who && (one.rule === offer.rule || now - one.ts < Ruleset.OFFER_GAP)) {
				return this;
			}
			counts.set(one.who, (counts.get(one.who) ?? 0) + 1);
		}
		counts.set(offer.who, (counts.get(offer.who) ?? 0) + 1);
		let leaving = counts.get(offer.who) > Ruleset.OFFERS_PER_SESSION ? offer.who : null;
		if (leaving === null && held.length >= Ruleset.OFFERS_MAX) {
			const most = Math.max(...counts.values());
			if (most < 2) {
				return this;
			}
			leaving = [...counts].find(([, count]) => count === most)[0];
		}
		const at = held.findIndex((one) => one.who === leaving);
		
		return new Ruleset(this.rules, this.digest, this.fetchedAt, this.usable, this.project, this.version, this.threats, this.stored, this.platforms,
			this.dropped, this.signIn, this.stepped, this.skew, this.soonest, [...held.filter((one, index) => index !== at), offer], this.revision, this.vouched,
			this.limits);
	}
	
	/** this ruleset without the offers `drop` picks; itself where it picks none */
	withoutOffers(drop) {
		const offers = this.offers.filter((offer) => drop(offer) === false);
		if (offers.length === this.offers.length) {
			return this;
		}
		
		return new Ruleset(this.rules, this.digest, this.fetchedAt, this.usable, this.project, this.version, this.threats, this.stored, this.platforms,
			this.dropped, this.signIn, this.stepped, this.skew, this.soonest, offers, this.revision, this.vouched,
			this.limits);
	}
	
	/** whether browser session `who`, its sha256 as an offer keeps it, is vouched for at `now` (vouchedHeld()) — the PHP twin's */
	vouches(who, now) {
		return this.vouchedHeld(now).some((entry) => entry.who === who);
	}
	
	/**
	 * the vouches that hold at `now` on the kernel's clock, in their order: written no later than `now` and less than
	 * VOUCH_LIFE before — the PHP twin's
	 */
	vouchedHeld(now) {
		// a vouch ahead of the clock is none: the clock was set back, or it was never this kernel's
		return this.vouched.filter((entry) => entry.ts <= now && now - entry.ts < Ruleset.VOUCH_LIFE);
	}
	
	/**
	 * This ruleset with browser session `who`, its sha256, vouched for at `now` (Kernel's vouch()): its entry written anew
	 * and last, the vouches that no longer hold left out, and past VOUCHED_MAX the oldest. Itself while the session was
	 * vouched for less than VOUCH_AGAIN ago: a host vouches on every request it proves, and the record takes one write an
	 * hour per session — the PHP twin's withVouch()
	 */
	withVouch(who, now) {
		const held = this.vouchedHeld(now);
		if (held.some((entry) => entry.who === who && now - entry.ts < Ruleset.VOUCH_AGAIN)) {
			return this;
		}
		const others = held.filter((entry) => entry.who !== who);
		
		return new Ruleset(this.rules, this.digest, this.fetchedAt, this.usable, this.project, this.version, this.threats, this.stored, this.platforms,
			this.dropped, this.signIn, this.stepped, this.skew, this.soonest, this.offers, this.revision, [...others, {who, ts: now}].slice(-Ruleset.VOUCHED_MAX),
			this.limits);
	}
	
	/**
	 * This ruleset without browser session `who`'s vouch, its sha256, and without every offer kept for it (Kernel's
	 * unvouch()), held or lapsed; itself where it holds neither — the PHP twin's withoutVouch()
	 */
	withoutVouch(who) {
		const vouched = this.vouched.filter((entry) => entry.who !== who);
		const offers = this.offers.filter((offer) => offer.who !== who);
		if (vouched.length === this.vouched.length && offers.length === this.offers.length) {
			return this;
		}
		
		return new Ruleset(this.rules, this.digest, this.fetchedAt, this.usable, this.project, this.version, this.threats, this.stored, this.platforms,
			this.dropped, this.signIn, this.stepped, this.skew, this.soonest, offers, this.revision, vouched,
			this.limits);
	}
	
	/** past the ceiling: codesafe gone silent, or the site kept from it, for longer than it */
	isStale(now, ceiling) {
		return this.fetchedAt + ceiling <= now;
	}
	
	/**
	 * What a kernel holds past its ceiling: the rules whose mode blocks — match, rate and vpatch alike — each until its
	 * own expires_at, the door's UTC `Y-m-d H:i:s`, none for good. A rule that only observes lapses, so does one past
	 * its expiry or with an expiry this kernel cannot read, and the threat section with them: its addresses are a score
	 * that decays over days, and a dynamic address changes hands — the PHP twin's
	 */
	pastCeiling(now) {
		// against the door's clock, as current() reads an expiry
		const held = this.rules.filter((rule) => Ruleset.blocks(rule.mode) && Ruleset.#holdsAt(rule.expires_at ?? null, now - this.skew));
		
		return new Ruleset(held, this.digest, this.fetchedAt, this.usable, this.project, this.version, null, this.stored, this.platforms, this.dropped,
			this.signIn, this.stepped, this.skew, this.soonest, this.offers, this.revision, this.vouched,
			this.limits);
	}
	
	/** whether a rule's expires_at lies ahead of `now`: null never expires; anything but the door's UTC `Y-m-d H:i:s` has */
	static #holdsAt(expires, now) {
		if (expires === null) {
			return true;
		}
		const expiry = Ruleset.expiryOf(expires);
		
		return expiry !== null && now < expiry;
	}
	
	/**
	 * Whether a rule is one this kernel can judge — a vpatch in the words of these platform modules, a regex the gate
	 * passes (RegexGate); one that is not is dropped from the ruleset
	 */
	static wellFormed(rule, platforms = []) {
		if (rule !== null && typeof rule === 'object' && Ruleset.isVpatch(rule)) {
			return Ruleset.vpatchWellFormed(rule, platforms);
		}
		
		return rule !== null && typeof rule === 'object'
			&& Number.isInteger(rule.id)
			&& FIELDS.includes(rule.field)
			&& OPS.includes(rule.op)
			&& typeof rule.value === 'string' && phpTrim(rule.value) !== '' && Buffer.byteLength(rule.value, 'utf8') <= VALUE_MAX
			&& (rule.ci === undefined || typeof rule.ci === 'boolean')
			&& typeof rule.mode === 'string'
			&& (rule.kind === undefined || KINDS.includes(rule.kind))
			&& (Ruleset.isRate(rule) === false || Ruleset.rateWellFormed(rule.rate))
			// last: the cheap checks first, and the gate reads a string; a pattern it keeps at the floor is kept
			&& (rule.op !== 'regex' || RegexGate.refusal(rule.value, rule.ci ?? true) === null || RegexGate.floorOnly(rule.value, rule.ci ?? true));
	}
	
	/**
	 * The well-formed rules within the door's caps, in the door's order: at
	 * most RULES_MAX match and rate rules, ADDRESS_RULES_MAX match rules on
	 * one address beside them and VPATCHES_MAX virtual patches (slotOf()) —
	 * what is past them is dropped, so no door serves a kernel more work per
	 * request than codesafe's would. At the pull (`pulled`) a match rule that
	 * would refuse every visitor is dropped too, and named in the record's
	 * `dropped`, which a read leaves out again (fromRecord())
	 */
	static kept(rules, platforms = [], pulled = false) {
		const kept = {match: 0, vpatch: 0, address: 0};
		const caps = {match: Ruleset.RULES_MAX, vpatch: Ruleset.VPATCHES_MAX, address: Ruleset.ADDRESS_RULES_MAX};
		
		// the gate's work over every pattern within one budget (RegexGate.pulling()): a rule past it is left out
		return RegexGate.pulling(() => rules.filter((rule) => {
			if (Ruleset.wellFormed(rule, platforms) === false
				|| (pulled && Ruleset.isVpatch(rule) === false && Ruleset.isRate(rule) === false && Ruleset.reachesEverything(rule))) {
				return false;
			}
			const slot = Ruleset.slotOf(rule);
			if (kept[slot] >= caps[slot]) {
				return false;
			}
			kept[slot]++;
			
			return true;
		}));
	}
	
	/**
	 * Whether a match rule would refuse every visitor: it holds on an
	 * ordinary request (ORDINARY) or names an address range wider than a /8
	 * (a /32 of IPv6). Such a rule is no patch but the site down, whoever set
	 * it or served it, and a kernel keeps none. A rate rule over every
	 * request is a site's ceiling and is not asked — the PHP twin's, case for case
	 */
	static reachesEverything(rule) {
		const value = rule.value.trim();
		if (rule.op === 'cidr') {
			const [address, bits] = value.split('/', 2);
			const family = isIP(address ?? '');
			
			// a bare address, or no address at all, is no range
			return family !== 0 && typeof bits === 'string' && /^[0-9]+$/.test(bits)
				&& Number(bits) < (family === 4 ? Ruleset.CIDR_V4_MIN : Ruleset.CIDR_V6_MIN);
		}
		const ordinary = Ruleset.ORDINARY[rule.field];
		
		return ordinary !== undefined && Kernel.match(rule, ordinary) !== null;
	}
	
	/** no `kind` is a match rule — every rule an older door ever served */
	static isRate(rule) {
		return (rule?.kind ?? 'match') === 'rate';
	}
	
	static isVpatch(rule) {
		return (rule?.kind ?? 'match') === KIND_VPATCH;
	}
	
	/**
	 * Whether a match rule names one address: on the ip field, an `equals` whose value is an address, or a `cidr`
	 * with a bare address or a prefix as long as the address (/32, /128 of IPv6). It costs one comparison a request,
	 * so it is counted against a cap of its own (slotOf()) — the PHP twin's and the door's, case for case
	 */
	static isAddress(rule) {
		if (Ruleset.isRate(rule) || Ruleset.isVpatch(rule) || rule?.field !== 'ip' || typeof rule.value !== 'string') {
			return false;
		}
		const value = phpTrim(rule.value);
		const slash = value.indexOf('/');
		const packed = Kernel.pack(slash === -1 ? value : value.slice(0, slash));
		if (packed === null) {
			return false;
		}
		if (slash === -1) {
			return rule.op === 'equals' || rule.op === 'cidr';
		}
		const bits = value.slice(slash + 1);
		
		// a prefix shorter than the address is a range; an `equals` never reads one
		return rule.op === 'cidr' && /^\d{1,3}$/.test(bits) && Number(bits) === packed.length * 8;
	}
	
	/** the cap a rule is counted against (kept()): the virtual patches', the one-address rules' or the match and rate rules' */
	static slotOf(rule) {
		if (Ruleset.isVpatch(rule)) {
			return 'vpatch';
		}
		
		return Ruleset.isAddress(rule) ? 'address' : 'match';
	}
	
	/**
	 * Whether a rule is a vpatch on a handler a platform module names: one of its conditions, plain or in a group, reads a
	 * module's frame target (WordPress's `rest`). Such a rule reads the method that handler runs as (Kernel.values()), and
	 * a host that hands the kernel the handler its app matched judges it there again (Kernel's routed()) — the PHP twin's
	 */
	static framed(rule, platforms = []) {
		if (Ruleset.isVpatch(rule) === false) {
			return false;
		}
		
		return (Array.isArray(rule.conditions) ? rule.conditions : []).some((entry) =>
			(entry !== null && typeof entry === 'object' && Object.hasOwn(entry, GROUP_ANY) ? (Array.isArray(entry[GROUP_ANY]) ? entry[GROUP_ANY] : []) : [entry])
				.some((member) => Ruleset.frameOf(String(member?.target ?? ''), platforms) !== null));
	}
	
	/**
	 * Whether a vpatch entry selects the handler a request reaches — its
	 * entry point: a platform module's target (a route), or an ENTRY_TESTS
	 * test on a value as sent (no decode steps) of any target but an
	 * upload's contents; a group when every member does. A negation, a
	 * payload test, a nonce or exists says what the exploit carries
	 */
	static selects(entry, platforms = []) {
		if (entry !== null && typeof entry === 'object' && Object.hasOwn(entry, GROUP_ANY)) {
			return (Array.isArray(entry[GROUP_ANY]) ? entry[GROUP_ANY] : []).every((member) => Ruleset.selects(member, platforms));
		}
		const target = String(entry?.target ?? '');
		
		return Ruleset.frameOf(target, platforms) !== null
			|| (ENTRY_TESTS.includes(entry?.test) && (entry?.decode ?? []).length === 0 && target.startsWith('file-content:') === false);
	}
	
	/**
	 * The module among `platforms` that reads a target: one whose targets() names it, or whose optional prefixes() names
	 * its prefix and a name follows (`xmlrpc:0`); null when none does — a target no module given names is never read
	 */
	static targetOf(target, platforms) {
		const frame = Ruleset.frameOf(target, platforms);
		if (frame !== null) {
			return frame;
		}
		const at = target.indexOf(':');
		if (at === -1 || at === target.length - 1) {
			return null;
		}
		const prefix = target.slice(0, at);
		for (const platform of platformsOf(platforms)) {
			if (typeof platform.prefixes === 'function' && platform.prefixes().includes(prefix)) {
				return platform;
			}
		}
		
		return null;
	}
	
	/** the module among `platforms` whose targets() names a target, a frame target of its own; null when none does */
	static frameOf(target, platforms) {
		for (const platform of platformsOf(platforms)) {
			if (platform.targets().includes(target)) {
				return platform;
			}
		}
		
		return null;
	}
	
	/** the module among `platforms` whose decodes() takes a step; null when none does — a step no module given decodes yields nothing */
	static decoderOf(step, platforms) {
		for (const platform of platformsOf(platforms)) {
			if (platform.decodes(step)) {
				return platform;
			}
		}
		
		return null;
	}
	
	/** whether a target is a frame target — one of TARGETS or a module's: it names no parameter, so its value stands in only when no parameter's matched */
	static isFrame(target, platforms) {
		return TARGETS.includes(target) || Ruleset.frameOf(target, platforms) !== null;
	}
	
	/**
	 * Whether a rule's (or the threat section's) mode blocks under enforce:
	 * `block`, or `proven` from a codesafe before rule modes. Anything else —
	 * observe, a word this kernel does not know — only observes
	 */
	static blocks(mode) {
		return mode === MODE_BLOCK || mode === MODE_PROVEN;
	}
	
	/** a vpatch: an int id, a mode, a `who` off the vocabulary, 1 to CONDITIONS_MAX entries each well formed in these modules' words */
	static vpatchWellFormed(rule, platforms = []) {
		return Number.isInteger(rule.id) && typeof rule.mode === 'string' && Ruleset.whoWellFormed(rule.who)
			&& Array.isArray(rule.conditions) && rule.conditions.length >= 1 && rule.conditions.length <= CONDITIONS_MAX
			&& rule.conditions.every((entry) => Ruleset.entryWellFormed(entry, platforms));
	}
	
	/** a vpatch's entry: a plain condition, or a group of GROUP_MIN to GROUP_MAX plain conditions under `any` and nothing else */
	static entryWellFormed(entry, platforms = []) {
		if (entry !== null && typeof entry === 'object' && Array.isArray(entry) === false && Object.hasOwn(entry, GROUP_ANY)) {
			const members = entry[GROUP_ANY];
			if (Object.keys(entry).length !== 1 || Array.isArray(members) === false || members.length < GROUP_MIN || members.length > GROUP_MAX) {
				return false;
			}
			
			// no group in a group, nothing the host answers or reads: one unanswered branch would answer for the others
			return members.every((member) => member !== null && typeof member === 'object' && Array.isArray(member) === false
				&& Object.hasOwn(member, GROUP_ANY) === false && HOST_TESTS.includes(member.test) === false
				&& (typeof member.target === 'string' && member.target.startsWith('file-content:')) === false && Ruleset.conditionWellFormed(member, platforms));
		}
		
		return Ruleset.conditionWellFormed(entry, platforms);
	}
	
	static whoWellFormed(who) {
		return who === WHO_ANYONE || who === WHO_ANONYMOUS || (typeof who === 'string' && /^lacks:[a-z0-9_]{1,64}$/.test(who));
	}
	
	/**
	 * A target off the vocabulary (the core's or a module's); a decode list off its own; a value the test can read — a
	 * list, a count, or a bounded string, and for regex and not_regex a pattern the gate passes (RegexGate)
	 */
	static conditionWellFormed(condition, platforms = []) {
		if (condition === null || typeof condition !== 'object' || Array.isArray(condition) || Ruleset.targetWellFormed(condition.target, platforms) === false
			|| TESTS.includes(condition.test) === false
			|| (condition.ci !== undefined && condition.ci !== null && typeof condition.ci !== 'boolean')) {
			return false;
		}
		const decode = condition.decode ?? [];
		if (Array.isArray(decode) === false || decode.length > DECODE_STEPS_MAX || decode.some((step) => Ruleset.decodeWellFormed(step, platforms) === false)) {
			return false;
		}
		const {test, value} = condition;
		if (BARE_TESTS.includes(test)) {
			return true;
		}
		if (LIST_TESTS.includes(test)) {
			return Array.isArray(value) && value.length > 0 && value.length <= LIST_MAX
				&& value.every((item) => typeof item === 'string' && Buffer.byteLength(item, 'utf8') <= VALUE_MAX);
		}
		if (test === 'longer_than') {
			return Number.isInteger(value) && value >= 0 && value <= BODY_CAP;
		}
		if (test === 'greater_than' || test === 'less_than') {
			return Number.isInteger(value) && Math.abs(value) <= NUMBER_MAX;
		}
		
		return typeof value === 'string' && phpTrim(value) !== '' && Buffer.byteLength(value, 'utf8') <= VALUE_MAX
			&& ((test !== 'regex' && test !== 'not_regex') || RegexGate.refusal(value, condition.ci ?? true) === null
				|| RegexGate.floorOnly(value, condition.ci ?? true));
	}
	
	/** a decode step: one of DECODES, `json:` and a path the json: target would take, or one of a module's own (decodes()) */
	static decodeWellFormed(step, platforms = []) {
		return DECODES.includes(step) || (typeof step === 'string' && step.startsWith('json:') && step !== 'json:' && Ruleset.targetWellFormed(step))
			|| Ruleset.decoderOf(step, platforms) !== null;
	}
	
	/** `method`, `path`, `json-values`, a module's own (`rest`, `xmlrpc:0`), or a prefix and a name (`query:file`); the keys targets may name the top level ('') */
	static targetWellFormed(target, platforms = []) {
		if (typeof target !== 'string' || Buffer.byteLength(target, 'utf8') > 200) {
			return false;
		}
		if (Ruleset.isFrame(target, platforms) || Ruleset.targetOf(target, platforms) !== null || target === TARGET_JSON_VALUES) {
			return true;
		}
		const at = target.indexOf(':');
		if (at === -1) {
			return false;
		}
		const prefix = target.slice(0, at);
		const name = target.slice(at + 1);
		
		return TARGET_PREFIXES.includes(prefix) && (name !== '' || prefix === 'query-keys' || prefix === 'body-keys');
	}
	
	static rateWellFormed(rate) {
		return rate !== null && typeof rate === 'object'
			&& RATE_KEYS.includes(rate.key)
			&& Number.isInteger(rate.limit) && rate.limit >= 1 && rate.limit <= RATE_LIMIT_MAX
			&& Number.isInteger(rate.window) && rate.window >= 1 && rate.window <= RATE_WINDOW_MAX;
	}
}

/**
 * The ruleset in memory and, when a path is given, in a JSON file (written
 * temp + rename — a restart re-reads it, so a fresh process is shielded
 * before its first pull). Counters, hits and the report-once gate live in
 * memory, per process.
 *
 * The file may sit in a shared directory (os.tmpdir(), for one), so neither
 * side trusts the path: the temp file is a fresh
 * random name created exclusively ('wx', 0600 — a link planted there fails
 * the open instead of being written through), a link at the final path is
 * removed before the rename replaces it, and a read takes only a regular
 * file that is no link — on POSIX one this user owns that nobody else can
 * write. Anything else reads as no store: the next pull writes a real one
 */
export class Store {
	#record;
	#loaded = false;
	#forced = false;
	#failedAt = 0;
	#locked = false;
	/** the token of the record's lock this store holds (hold()); null for none */
	#held = null;
	/** the vouches the store did not take (vouchFailed()): session key => when */
	#vouchFailed = new Map();
	/** whether the last write() found the file refusing the record (fileRefused()) */
	#fileRefused = false;
	#counters = new Map();
	/** a network's keys new to their window counted on their own under pressure (#counts()): name => {count, until} */
	#networks = new Map();
	/** the keys a network had while the counters kept their reserve free (#had()): name => {count, until}, #HAD_MAX at most */
	#keysHad = new Map();
	#hits = new Map();
	#once = new Map();
	/** the hold's marks (#claims()): name => the second it ends */
	#marks = new Map();
	#prunedAt = new Map();
	/** each map's iterator from its oldest entry on (#oldest()) */
	#fronts = new Map();
	
	/**
	 * Entries the report-once gate and the networks' counts (#counts()) hold at
	 * most. Past it the entry written longest ago leaves — a Map iterates in
	 * insertion order and a write moves its entry to the end, so that is the
	 * coldest key. 20000 entries are a few MB. The rate counters are never
	 * evicted: they have their own bound (RATE_KEYS_MAX)
	 */
	static KEYS_MAX = 20000;
	/**
	 * the share of RATE_KEYS_MAX the rate counters leave free (rate()): with fewer entries free, a key new to its
	 * window is counted on its own only while its network (Kernel.rateFold()) has brought no more than
	 * RATE_NETWORK_KEYS such keys in the bucket, the rest on the network's one fold counter, so a flood rotating
	 * addresses or names inside one network stops growing the map before it is full; until then every key is counted
	 * apart — the PHP twin's RATE_RESERVE, of APCu's memory
	 */
	static RATE_RESERVE = 0.0625;
	/**
	 * the keys new to their window a network counts on their own in a bucket under pressure — the PHP twin's; 0
	 * counts no key new to its window under pressure at all, on its own or on a fold: such a key passes, and a
	 * flood takes no more memory
	 */
	static RATE_NETWORK_KEYS = 32;
	/**
	 * the rate counters, every rule's buckets together, at which a key new to its window takes the room of a cold one
	 * (#counts()): the counter written longest ago at no more than half its rule's limit leaves, one whose key was
	 * counted in the bucket before only when none such without is among the first EVICT_SCAN (#evictCold()); one past
	 * half its limit never does, so no flood makes a count near its limit start again; with none cold among them the
	 * new key is counted on its network's fold where that is held, else not at all. Some 230 bytes a counter, 36 MiB
	 * full: about the counters the PHP twin's APCu holds in its default 32 MB, so a flood folds here no sooner than
	 * there. A key counted in the window is counted on, one bucket more each, so the map holds at most twice this
	 */
	static RATE_KEYS_MAX = 163840;
	/**
	 * the entries the keys a network had (#keysHad) hold at most: twice what one-address networks take, one in
	 * sixteen of RATE_KEYS_MAX, so busier ones keep theirs; past it the one written longest ago leaves, and its
	 * network is counted again from its next key in the sample
	 */
	static #HAD_MAX = Store.RATE_KEYS_MAX / 8;
	/** the counters a key new to a full map looks at for a cold one (#counts()), each hot one sent to the back */
	static EVICT_SCAN = 8;
	/** the milliseconds hold() waits at most for the record's lock, asking again every LOCK_STEP_MS */
	static LOCK_WAIT_MS = 50;
	static LOCK_STEP_MS = 5;
	/** a lock file older than this many milliseconds is a holder that died: taken over (hold()) */
	static LOCK_STALE_MS = 10000;
	/** what hold() waits on between two asks: nothing ever wakes it, so it sleeps the step */
	static #pause = new Int32Array(new SharedArrayBuffer(4));
	
	/** the claims counted under a name (within()): name => {count, until}, the second its window ends */
	#within = new Map();
	
	constructor(file = '') {
		this.file = String(file ?? '');
	}
	
	/**
	 * The record as stored — from memory, else from the file; null = no
	 * store (ignorance). Ruleset.fromRecord() holds it to its seal, so
	 * nothing is changed before it reads it
	 */
	read() {
		if (this.#loaded === false) {
			this.#loaded = true;
			this.#record = this.#fromFile();
		}
		
		return this.#record;
	}
	
	/**
	 * The record every process shares, read afresh: the file's, never this process's copy in memory that another
	 * process's write left behind; the one in memory only where its revision is higher (a write the file did not take)
	 * or there is no file. Ordered by the record's own count of writes (Ruleset.revisionOf()), never by a clock that may
	 * be set back. What a pull, an offer and a step back are written onto (Kernel's #rewrite(), pull()) and what a
	 * host's screen lists (Kernel's offersFor()) — the PHP twin's shared()
	 */
	shared() {
		const file = this.#fromFile();
		const own = this.#loaded ? this.#record : null;
		
		return own && (file === null || Ruleset.revisionOf(own) > Ruleset.revisionOf(file)) ? own : file;
	}
	
	/** the file's record; null for no file, one this kernel may not read (Store.readOwn()) or anything but a JSON object */
	#fromFile() {
		if (this.file === '') {
			return null;
		}
		try {
			const record = JSON.parse(Store.readOwn(this.file));
			
			return record && typeof record === 'object' && Array.isArray(record) === false ? record : null;
		} catch {
			return null;
		}
	}
	
	/**
	 * never throws: a failed file write leaves the old file, and this process keeps the record in memory. `pulled`
	 * false for a record this site changed between pulls (an offer, a vouch, a step back): a pull a request forced is
	 * still owed, and where there is a file the file is the truth — the write counts only when the file took it, and
	 * this process keeps it only then, so its copy never runs ahead of the file with a revision the file never had
	 * (shared()); false then. A write under the record's lock (hold()) whose lock another process took over by the time
	 * of the rename (holding(), asked right before it) is a failed file write: the other holder's write stands. Whether
	 * the file refused it is kept for the caller to tell (fileRefused())
	 */
	write(record, pulled = true) {
		this.#fileRefused = false;
		if (this.file !== '') {
			const temp = Store.tempPath(this.file);
			let fd = null;
			let created = false;
			let written = false;
			try {
				// exclusive: an existing file or a link at the name fails the open
				fd = openSync(temp, 'wx', 0o600);
				created = true;
				writeSync(fd, JSON.stringify(record));
				closeSync(fd);
				fd = null;
				Store.unlinkLink(this.file);
				// the lock taken over as stale while the temp was written: two holders never rename at once
				if (this.holding() === false) {
					throw new Error('the record\'s lock was taken over');
				}
				renameSync(temp, this.file);
				written = true;
			} catch {
				if (fd !== null) {
					try {
						closeSync(fd);
					} catch {
						// closed already
					}
				}
				if (created) {
					try {
						// only a temp this call created: after a failed 'wx' the name is someone else's
						unlinkSync(temp);
					} catch {
						// nothing to clean up
					}
				}
			}
			this.#fileRefused = written === false;
			// a change between pulls the file did not take is made nowhere
			if (written === false && pulled === false) {
				return false;
			}
		}
		this.#record = record;
		this.#loaded = true;
		if (pulled) {
			this.#forced = false;
		}
		
		return true;
	}
	
	/**
	 * Whether the last write() found the file refusing the record: a link at its name, a full disk, a folder out of
	 * reach, a lock taken over. False where it took it or there is no file — the PHP twin's
	 */
	fileRefused() {
		return this.#fileRefused;
	}
	
	/**
	 * A pulled record kept in this process's memory alone, the file left as it is: what a pull whose write the record's
	 * lock held off judges by, as a failed file write leaves it (write()); its revision is past the file's, so shared()
	 * hands it on to the next write while the file holds no newer one
	 */
	keep(record) {
		this.#record = record;
		this.#loaded = true;
		this.#forced = false;
	}
	
	/** the clock Ruleset.fromRecord() clamps a future fetched_at against, in ms — a seam for the tests */
	static clock = () => Date.now();
	
	/** a fresh, unguessable name beside the file — the rename stays on one volume */
	static tempPath(file) {
		return `${file}.${randomBytes(12).toString('hex')}.tmp`;
	}
	
	/** a link at the final path goes before the rename — renaming over it must never be what a platform follows */
	static unlinkLink(file) {
		try {
			if (lstatSync(file).isSymbolicLink()) {
				unlinkSync(file);
			}
		} catch {
			// nothing there
		}
	}
	
	/**
	 * The file's text — only a regular file that is no link (O_NOFOLLOW where
	 * the platform has it, lstat before the open everywhere), on POSIX one
	 * this user owns and nobody else can write; anything else throws
	 */
	static readOwn(file) {
		if (lstatSync(file).isFile() === false) {
			throw new Error('not a regular file');
		}
		const fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
		try {
			const stat = fstatSync(fd);
			if (stat.isFile() === false) {
				throw new Error('not a regular file');
			}
			if (typeof process.getuid === 'function' && (stat.uid !== process.getuid() || (stat.mode & 0o022) !== 0)) {
				throw new Error('not this user\'s file');
			}
			
			return readFileSync(fd, 'utf8');
		} finally {
			closeSync(fd);
		}
	}
	
	/**
	 * The record's lock across processes: `<file>.lock` created exclusively ('wx': a name that exists, a link too, fails;
	 * 0600) holding a token of this call's, asked again every LOCK_STEP_MS until `wait` ms (LOCK_WAIT_MS) have passed
	 * while another holds it — the thread sleeps between asks, so a request waits that long at most; 0 asks once. What a write onto the record
	 * (Kernel's #rewrite()) and a pull's write hold from their read of the record to its rename, so neither replaces what
	 * the other wrote; each asks holding() right before its write. True once held; false where another holds it past the
	 * wait. A lock file written more than LOCK_STALE_MS ago or ahead of the clock is a holder that died and is taken over
	 * (#takeStale()). A store without a file holds nothing, nor one whose lock file cannot be made for any other reason
	 * than another's (its directory out of reach, where the record's file cannot be written either): true, the write
	 * goes on unlocked; on Windows a lock its holder is removing is waited for like one held (#leaving())
	 * — the PHP twin's hold()
	 */
	hold(wait = Store.LOCK_WAIT_MS) {
		if (this.file === '' || this.#held !== null) {
			return true;
		}
		const path = `${this.file}.lock`;
		const token = randomBytes(12).toString('hex');
		const until = Date.now() + wait;
		for (;;) {
			try {
				const fd = openSync(path, 'wx', 0o600);
				try {
					writeSync(fd, token);
				} finally {
					closeSync(fd);
				}
				this.#held = token;
				
				return true;
			} catch (error) {
				// a lock file another local user made (a shared /tmp) is none of this user's processes': it never holds a write off
				if ((error?.code !== 'EEXIST' && Store.#leaving(error) === false) || Store.#foreign(path)) {
					return true;
				}
			}
			// a dead holder's lock gone: asked again at once
			if (Store.#takeStale(path)) {
				continue;
			}
			if (Date.now() >= until) {
				return false;
			}
			Atomics.wait(Store.#pause, 0, 0, Store.LOCK_STEP_MS);
		}
	}
	
	/**
	 * Whether this store may write under the record's lock (hold()): true where it holds no token (none taken, or it
	 * went on unlocked), else only while the lock file still holds this store's token — a process that took it over as
	 * stale meanwhile, or a lock file gone, answers false and nothing is written
	 */
	holding() {
		if (this.#held === null) {
			return true;
		}
		try {
			return readFileSync(`${this.file}.lock`, 'utf8') === this.#held;
		} catch {
			return false;
		}
	}
	
	/** the record's lock let go (hold()): its file removed only while it holds this store's token; nothing where none is held */
	release() {
		if (this.#held === null) {
			return;
		}
		const path = `${this.file}.lock`;
		try {
			// a lock taken over as stale is another holder's now
			if (readFileSync(path, 'utf8') === this.#held) {
				unlinkSync(path);
			}
		} catch {
			// gone already
		}
		this.#held = null;
	}
	
	/**
	 * Whether an exclusive open failed on a lock file its holder is removing: Windows refuses the name with EPERM
	 * until the removal is done, where POSIX says EEXIST or makes the file. Such a lock is asked again like one that
	 * exists: a write going on unlocked there replaces what the holder wrote
	 */
	static #leaving(error) {
		return process.platform === 'win32' && error?.code === 'EPERM';
	}
	
	/** whether the file at `path` belongs to another user, where the platform tells owners (POSIX); false where it cannot be read */
	static #foreign(path) {
		try {
			return typeof process.getuid === 'function' && lstatSync(path).uid !== process.getuid();
		} catch {
			return false;
		}
	}
	
	/**
	 * Whether the lock file at `path` was a dead holder's and is gone now: written more than LOCK_STALE_MS ago or ahead
	 * of the clock, moved aside under a name of its own (one process alone moves it) and removed. A file that is no
	 * longer the one judged stale — another process took that one over and made a new lock in between — goes back where
	 * it was, unless a newer one stands there already
	 */
	static #takeStale(path) {
		try {
			const stat = lstatSync(path);
			// either way: a lock dated ahead (the clock set back) would otherwise hold every write off until it caught up
			if (Math.abs(Date.now() - stat.mtimeMs) < Store.LOCK_STALE_MS) {
				return false;
			}
			const aside = Store.tempPath(path);
			renameSync(path, aside);
			const moved = lstatSync(aside);
			if (moved.ino !== stat.ino || moved.mtimeMs !== stat.mtimeMs) {
				try {
					linkSync(aside, path);
				} catch {
					// a newer lock stands
				}
				unlinkSync(aside);
				
				return false;
			}
			unlinkSync(aside);
			
			return true;
		} catch {
			// gone already, or another process moved it first: asked again
			return false;
		}
	}
	
	/** one pull at a time in this process */
	lock() {
		if (this.#locked) {
			return false;
		}
		this.#locked = true;
		
		return true;
	}
	
	unlock() {
		this.#locked = false;
	}
	
	forcePull(on = true) {
		this.#forced = on;
	}
	
	pullForced() {
		return this.#forced;
	}
	
	/** a pull that failed at `at` (Kernel.RETRY holds the next off), 0 for one that did not: one process, its memory */
	pullFailed(at) {
		this.#failedAt = at;
	}
	
	/** when the last pull failed, 0 when it did not */
	pullFailedAt() {
		return this.#failedAt;
	}
	
	/**
	 * Browser session `key`'s vouch (its sha256) that the store did not take at `at`: Kernel's vouch() asks no write of
	 * it again for Ruleset.VOUCH_AGAIN — this process's memory; the entries past it leave at the next — the PHP twin's
	 * vouchFailed()
	 */
	vouchFailed(key, at) {
		for (const [one, when] of this.#vouchFailed) {
			if (when + Ruleset.VOUCH_AGAIN <= at || when > at) {
				this.#vouchFailed.delete(one);
			}
		}
		this.#vouchFailed.set(key, at);
	}
	
	/** when session `key`'s vouch was last not taken (vouchFailed()), 0 for never */
	vouchFailedAt(key) {
		return this.#vouchFailed.get(key) ?? 0;
	}
	
	/**
	 * One more request for a rate rule's key, and its count: fixed windows,
	 * two adjacent buckets — the current one's count plus the previous one's
	 * weighted by how much of it the sliding window still covers. Every key
	 * is counted apart, and none past half its `limit` is evicted. Only with
	 * fewer than RATE_RESERVE of RATE_KEYS_MAX free does a key new to the
	 * window past its `network`'s (Kernel.rateFold()) first
	 * RATE_NETWORK_KEYS in the bucket count on the network's fold instead,
	 * one count for all of them shared among the keys the network had while
	 * the counters kept their reserve free (#had()) — judged against the
	 * rule's limit for each of them, as one key's for a network that had
	 * none — the PHP twin's, whose bound is APCu's memory; with none free and
	 * no counter cold enough to leave nor a fold held (#counts()) it is not
	 * counted
	 */
	rate(ruleId, key, window, now, network = '', limit = Infinity) {
		if (window < 1) {
			return null;
		}
		const bucket = Math.floor(now / window);
		let head = `${ruleId}:${key}:`;
		// the keys a fold's count is shared among; null for a key's own count
		let share = null;
		// a key with a count in the window is counted on; one new to it as #counts() says: on its own, on its network's
		// fold — `f` starts no rule id, so no key's counter is ever a fold — or not at all: RATE_NETWORK_KEYS 0, or no room
		if (this.#counters.has(head + (bucket - 1)) === false && this.#counters.has(head + bucket) === false) {
			const own = this.#counts(ruleId, network, window, bucket, now);
			if (own === null) {
				return 0;
			}
			if (own === false) {
				head = `f${ruleId}:${network}:`;
				share = this.#had(ruleId, network, window, bucket, now);
			}
		}
		const held = this.#counters.get(head + bucket);
		const current = (held?.count ?? 0) + 1;
		// kept through the next window, where it is the previous bucket; #counts() alone makes room, never #put(); `kept`:
		// its key was counted in the bucket before, so a full map lets it go last (#evictCold())
		this.#put(this.#counters, head + bucket, {count: current, until: (bucket + 2) * window, half: limit / 2,
			kept: held?.kept ?? this.#counters.has(head + (bucket - 1))}, now, Infinity);
		// a key's first request of the bucket while the counters keep their reserve free: one more key its network had,
		// read as the bucket before by the next one
		if (share === null && current === 1 && network !== '' && this.#roomy()) {
			const name = `${ruleId}:${network}:${bucket}`;
			// the count starts at the network's first key in the sample (a sha256 opening with 0, one key in 16 — the PHP
			// twin's) or at its first key where it was counted the bucket before: a network of one key takes an entry one
			// time in 16, and a busy one misses only the few keys before its first in the sample
			if (this.#keysHad.has(name) || this.#keysHad.has(`${ruleId}:${network}:${bucket - 1}`)
				|| createHash('sha256').update(key, 'utf8').digest('hex').startsWith('0')) {
				this.#put(this.#keysHad, name, {count: (this.#keysHad.get(name)?.count ?? 0) + 1, until: (bucket + 2) * window}, now,
					Store.#HAD_MAX);
			}
		}
		const previous = this.#counters.get(head + (bucket - 1))?.count ?? 0;
		const covered = 1 - (now - bucket * window) / window;
		
		return (current + previous * covered) / (share ?? 1);
	}
	
	/**
	 * The keys a folded network had while the counters kept their reserve free (rate()), counted from its first key in
	 * the sample, in this bucket or the one before, at least 1: its fold's count is shared among them. The bucket before's count is carried into this one, so
	 * a network folded through a long flood keeps it; nothing under pressure adds to it, so a network that brought its
	 * keys only then has 1 — the PHP twin's
	 */
	#had(ruleId, network, window, bucket, now) {
		const name = `${ruleId}:${network}:${bucket}`;
		const had = this.#keysHad.get(name)?.count ?? 0;
		const before = this.#keysHad.get(`${ruleId}:${network}:${bucket - 1}`)?.count ?? 0;
		if (before > had) {
			this.#put(this.#keysHad, name, {count: before, until: (bucket + 2) * window}, now, Store.#HAD_MAX);
		}
		
		return Math.max(1, had, before);
	}
	
	/** whether the counters keep RATE_RESERVE of RATE_KEYS_MAX free */
	#roomy() {
		return Store.RATE_KEYS_MAX - this.#counters.size >= Store.RATE_KEYS_MAX * Store.RATE_RESERVE;
	}
	
	/**
	 * Whether a rate key new to its window is counted on its own (true) or on its network's fold (false): on its own
	 * while the counters keep RATE_RESERVE of RATE_KEYS_MAX free, or its network has brought no more than
	 * RATE_NETWORK_KEYS such keys in the bucket, a count kept to the bucket's end in a map of its own; with none free
	 * a new counter needs a cold one's room (#evictCold()), a fold already held none — null where neither is there,
	 * and always under pressure with RATE_NETWORK_KEYS 0
	 */
	#counts(ruleId, network, window, bucket, now) {
		const free = Store.RATE_KEYS_MAX - this.#counters.size;
		if (free >= Store.RATE_KEYS_MAX * Store.RATE_RESERVE) {
			return true;
		}
		// none on their own: no network's count is kept either, so a new key takes no memory at all
		if (Store.RATE_NETWORK_KEYS === 0) {
			return null;
		}
		// the bucket is the last part and holds no `:`, so no two networks share a name
		const name = `${ruleId}:${network}:${bucket}`;
		const seen = (this.#networks.get(name)?.count ?? 0) + 1;
		this.#put(this.#networks, name, {count: seen, until: (bucket + 1) * window}, now);
		const own = seen <= Store.RATE_NETWORK_KEYS;
		if (own === false && this.#counters.has(`f${name}`)) {
			return false;
		}
		if (free > 0 || this.#evictCold()) {
			return own;
		}
		
		return null;
	}
	
	/**
	 * The counter written longest ago at no more than half its rule's limit leaves the full map, one whose key was not
	 * counted in the bucket before (a flood's one-request key) first: one whose key was leaves only when none of the
	 * first EVICT_SCAN is without. Every other one looked at goes to the back. False when none of them was cold
	 */
	#evictCold() {
		let kept = null;
		for (let scanned = 0; scanned < Store.EVICT_SCAN; scanned++) {
			const [name, value] = this.#oldest(this.#counters);
			this.#counters.delete(name);
			if (value.count <= value.half) {
				if (value.kept === false) {
					return true;
				}
				kept ??= name;
			}
			this.#counters.set(name, value);
		}
		if (kept === null) {
			return false;
		}
		this.#counters.delete(kept);
		
		return true;
	}
	
	/** how many entries the counter maps hold — {counters, networks, had, once, within, vouchFailed} */
	sizes() {
		return {counters: this.#counters.size, networks: this.#networks.size, had: this.#keysHad.size, once: this.#once.size,
			within: this.#within.size, vouchFailed: this.#vouchFailed.size};
	}
	
	/**
	 * The map a claimed name is kept in. The hold's marks (`hold:…`, a fixed few) are kept apart: the report-once names
	 * are as many as callers make them, their map drops its oldest when it is full, and a mark dropped there would let
	 * a second question out
	 */
	#claims(name) {
		return name.startsWith('hold:') ? this.#marks : this.#once;
	}
	
	/** true the first time a name is claimed within its ttl — the report-once gate */
	once(name, ttl, now = Math.floor(Date.now() / 1000)) {
		const claims = this.#claims(name);
		const until = claims.get(name);
		if (until !== undefined && until > now) {
			return false;
		}
		this.#put(claims, name, now + Math.max(1, ttl), now);
		
		return true;
	}
	
	/** whether a name claimed by once() is still held */
	claimed(name, now = Math.floor(Date.now() / 1000)) {
		const until = this.#claims(name).get(name);
		
		return until !== undefined && until > now;
	}
	
	/** a name claimed by once() given back before its ttl */
	unclaim(name) {
		this.#claims(name).delete(name);
	}
	
	/**
	 * Whether one more claim under a name stays within `limit` for its ttl, counted from the first: the cap of a
	 * report sent a few times a window. A claim past the limit counts on
	 */
	within(name, limit, ttl, now = Math.floor(Date.now() / 1000)) {
		const held = this.#within.get(name);
		const {count, until} = held !== undefined && held.until > now ? held : {count: 0, until: now + Math.max(1, ttl)};
		this.#put(this.#within, name, {count: count + 1, until}, now);
		
		return count + 1 <= limit;
	}
	
	/** one more hit for a rule in this minute — uncapped */
	hit(minute, ruleId, outcome) {
		const rules = this.#hits.get(minute) ?? new Map();
		const counts = rules.get(ruleId) ?? {observe: 0, block: 0, entry: 0, match: 0, authed: 0, spared: 0, unread: 0};
		if (outcome in counts) {
			counts[outcome]++;
		}
		rules.set(ruleId, counts);
		this.#hits.set(minute, rules);
		// minutes nobody took for three minutes are the rollup's loss, not a leak
		for (const old of this.#hits.keys()) {
			if (old < minute - 3) {
				this.#hits.delete(old);
			}
		}
	}
	
	/**
	 * a minute's counters, taken: {rule id: {observe, block, entry, match, authed, spared, unread}} — the verdicts and
	 * a vpatch's evidence; the heartbeat's `spared` is its `entry`, so a kernel that counts `spared` says so with the
	 * count its zeros are weighed against, as in PHP
	 */
	takeHits(minute) {
		const rules = this.#hits.get(minute);
		this.#hits.delete(minute);
		// copied here, not counted per request: one more field a minute, no work a request
		const heartbeat = rules?.get(Kernel.HEARTBEAT);
		if (heartbeat !== undefined) {
			heartbeat.spared = heartbeat.entry;
		}
		
		return rules ? Object.fromEntries(rules) : {};
	}
	
	/**
	 * One write to a counter map: moved to the end (delete + set — the
	 * insertion order is the eviction order), the expired entries swept at
	 * most once a second, and past KEYS_MAX the oldest written evicted. The
	 * sweep walks the whole map, so it never runs per request
	 */
	#put(map, name, value, now, max = Store.KEYS_MAX) {
		map.delete(name);
		map.set(name, value);
		if (this.#prunedAt.get(map) !== now) {
			this.#prunedAt.set(map, now);
			this.#prune(map, now);
		}
		while (map.size > max) {
			map.delete(this.#oldest(map)[0]);
		}
	}
	
	/**
	 * A map's entry written longest ago, [name, value], which the caller deletes or writes again: one iterator a map
	 * walks on from the last entry it gave. A new one from the front walks again every hole the deletions there
	 * left, so each new key at a full map would cost the time of the flood before it
	 */
	#oldest(map) {
		let step = this.#fronts.get(map)?.next();
		// an iterator done stays done, whatever is written after it
		if (step === undefined || step.done) {
			const front = map.entries();
			this.#fronts.set(map, front);
			step = front.next();
		}
		
		return step.value;
	}
	
	#prune(map, now) {
		for (const [name, value] of map) {
			// the once gate holds a bare expiry, a rate bucket and a network's count {count, until}
			if ((typeof value === 'number' ? value : value.until) <= now) {
				map.delete(name);
			}
		}
	}
}

/** pull() · judge() · report(). See the file header */
export class Kernel {
	/** seconds between two pulls of an unchanged ruleset */
	static INTERVAL = 300;
	/**
	 * seconds after the last successful pull past which the ruleset keeps only its blocking rules (Ruleset.pastCeiling()):
	 * a site kept from codesafe stays protected, and a codesafe incident neither disarms the fleet nor leaves it observing
	 * what codesafe would have dropped
	 */
	static CEILING = 86400;
	/** seconds a failed pull holds the next off, forced or not: a door that is down is asked once a minute */
	static RETRY = 60;
	static TIMEOUT_MS = 2000;
	/** the most bytes of a pull's answer the kernel decodes */
	static BODY_MAX = 2097152;
	/** the most bytes of a 401 the kernel reads: the door's refusal of a key is a few (#refusesKey()) */
	static REFUSAL_MAX = 4096;
	/** bytes of the matched fragment a verdict and its report carry */
	static MATCHED_MAX = 200;
	/**
	 * a blocking vpatch whose condition a cap or a budget cut — a JSON body past JSON_CAP, the decode budget, a module's
	 * bound, a regex's floor — at a handler none of its entries pins (REFUSE_UNREAD)
	 */
	static UNREAD_UNPINNED = 1;
	/**
	 * an entry whose module or test threw, anywhere beside UNREAD_UNPINNED, and a form whose reader threw (Facts'
	 * formThrew)
	 */
	static UNREAD_THROWN = 2;
	/** a value V8 threw on: a blocking match rule, and a blocking vpatch at a handler none of its entries pins */
	static UNREAD_GIVE_UP = 4;
	/** a pattern the gate keeps at the floor alone (RegexGate.floorOnly()), past what the floor read: as UNREAD_GIVE_UP */
	static UNREAD_FLOOR = 8;
	/** a blocking match rule over a value its floor cut, or a body past RAW_CAP */
	static UNREAD_MATCH = 16;
	/** an upload past what FILE_BUDGET left, at a handler none of a vpatch's entries pins */
	static UNREAD_UPLOAD = 32;
	/**
	 * what the kernel could not read of a JSON body it read itself, the adapter having handed no document (Facts'
	 * jsonOwn), or of a sub-request built from one: beside the place's own bits, and alone at the handler an entry pins.
	 * This kernel's alone: the PHP twin decodes php://input whatever the host does
	 */
	static UNREAD_OWN = 128;
	/**
	 * the places, as UNREAD_* bits, where what the kernel could not read refuses the request; anywhere else it is observed
	 * `unread` or `unanswered` and a later blocking rule still blocks. As the PHP twin: a cut where nothing pins the handler,
	 * a thrown entry, V8's throw, a match rule's cut and an upload past the budget refuse, as an attacker reaches
	 * each on any host and an honest request refused there is reported `unread`, never as an exploit, and the
	 * kernel's own reading of a JSON body, which the PHP twin does as php://input, refuses beside the place's own
	 * bits; the floor's cut alone observes (docs/shield.md weighs each)
	 */
	static REFUSE_UNREAD = Kernel.UNREAD_UNPINNED | Kernel.UNREAD_THROWN | Kernel.UNREAD_GIVE_UP | Kernel.UNREAD_MATCH
		| Kernel.UNREAD_UPLOAD | Kernel.UNREAD_OWN;
	/**
	 * The names whose value a report never carries (shown()): a password, a
	 * token, a session, a CSRF or one-time code, a reset, API or private key,
	 * a card's security code — the senders' secret names, restated because
	 * the kernel loads nothing else. The short words a query parameter uses
	 * for a credential (`key`, `code`, `auth`, `sig`, `otp`, `pin`, `hash`)
	 * only as the whole name. The PHP twin's SECRET_NAME, character for character
	 */
	static SECRET_NAME = new RegExp('pass(?:word|wd|phrase)?|pwd|token|secret|authori[sz]ation|cookie|session|sessid|csrf|xsrf|nonce|jwt|bearer'
		+ '|signature|credential|api[-_]?key|(?:private|access|consumer|licen[cs]e|encryption|signing|rp)[-_]?key|auth[-_]?(?:code|key)'
		+ '|backup[-_]?code|(?<![a-z0-9])(?:otp|totp|mfa|2fa)(?![a-z0-9])|card[-_]?(?:num|no|code|cvc|cvv|exp)|cc[-_]?(?:num|no)'
		+ '|(?<![a-z])(?:cvv2?|cvc2?|csc|ccv|iban)(?![a-z])|security[-_]?code|^(?:key|auth|code|sig|otp|pin|hash)$', 'i');
	/** how deep shown() looks for a secret-named field in a parsed body before it assumes one */
	static SECRET_DEPTH = 8;
static DOOR = '/api/v1/shield';
	static USER_AGENT = 'ovos-codesafe-shield-node/1';
	static HEADER_KINDS = 'X-Shield-Kinds';
	/**
	 * what this kernel can judge: the door serves only these, and `block` only to a mode-block reader; observe-all: an
	 * observe never ends judgement; trial: it reads a machine block's `trial` and the payload's `sign_in`; inside: it
	 * reads the tests `inside` and `cloud_metadata`; json-values: it reads the target of that name; address-rules: it
	 * keeps Ruleset.ADDRESS_RULES_MAX match rules on one address beside its match and rate rules; threat-ids: it counts
	 * a request from an address a person blocked under the block's number too; rules-N: it keeps N match and rate
	 * rules (Ruleset.RULES_MAX), and a door sends it no more
	 */
	static KINDS = 'match,rate,threat,vpatch,mode-block,observe-all,trial,limits,hold,inside,json-values,address-rules,threat-ids,'
		+ Ruleset.RULES_WORD + Ruleset.RULES_MAX;
	/**
	 * the Sec-Fetch-Site of a request a page of this site sent: the only one a refusal keeps an offer for (#offered()).
	 * Never `none` — a link opened from a mail app or typed — and never a request without the header
	 */
	static OFFER_SITE = 'same-origin';
	/**
	 * the Sec-Fetch-Mode of a request a person can have sent on purpose — a page opened, a form, a script's call — the
	 * only ones a refusal keeps an offer for (#offered()). Never `no-cors` — an image or a script a page loads by
	 * itself — nor `websocket`, nor a request without the header
	 */
	static OFFER_MODES = ['navigate', 'cors', 'same-origin'];
	/**
	 * the Sec-Fetch-Dest of such a request, exact: a page in the tab (`document`) or a script's call (`empty`) — the only
	 * ones a refusal keeps an offer for (#offered()). Never a page an `<object>`, an `<embed>` or an `<iframe>` loads by
	 * itself, nor a request without the header
	 */
	static OFFER_DESTS = ['document', 'empty'];
	/** how often a write onto the record (#rewrite()) reads it again when another writer replaced it between the read and the write */
	static STEP_TRIES = 3;
	/** the methods a sign-in form is sent with: only such a request is judged again without the form's own fields */
	static SIGN_IN_METHODS = ['GET', 'POST'];
	/**
	 * named after KINDS by a kernel whose host tells who is signed in (an `authed` answer for every caller): the door
	 * serves its threat section as the project's mode says
	 */
	static KIND_CALLER = 'caller';
	/**
	 * …and by one whose host cannot tell: the door serves it the threat section to observe, so a signed-in visitor behind a
	 * listed address is never refused. A kernel naming neither is served the section as the project's mode says
	 */
	static KIND_CALLER_UNKNOWN = 'caller-unknown';
	/**
	 * named behind KIND_CALLER by a kernel whose host learns who is signed in at a request's second look alone (an adapter
	 * built with `later` and no `authed`): it refuses a listed address where that look comes, and counts a request no
	 * second look comes for. A door that does not know the word reads KIND_CALLER as before
	 */
	static KIND_CALLER_LATER = 'caller-later';
	/**
	 * named behind KIND_CALLER_LATER by a kernel whose host says at a request's first look whether it carries
	 * anything a caller could be signed in by (an adapter given `credential`): a request that carries nothing is
	 * judged there as a visitor's, so a listed address is refused before any second look. A door that does not know
	 * the word ignores it
	 */
	static KIND_CREDENTIAL = 'credential';
	/**
	 * …and by one whose host does not say it: there a listed address is refused at the second look alone. A kernel
	 * naming neither says nothing of it
	 */
	static KIND_CREDENTIAL_UNKNOWN = 'credential-unknown';
	/**
	 * named by a kernel whose host tells which signed-in callers run the site (staffTold()): the door serves it a rule for
	 * everybody but staff as it stands (`lacks:staff`), a member judged as a visitor is; any other kernel is served that
	 * rule for callers who are not signed in
	 */
	static KIND_STAFF = 'staff';
	/**
	 * the reports of match rules and vpatches one request sends at most (#reported()): the counters count every rule,
	 * and a sender's minute budget for the Shield is shared with the blocks the alarm reads
	 */
	static REPORTS_MAX = 4;
	
	/**
	 * the platform modules this kernel reads — the door serves a rule in a module's words only to a pull that names
	 * the module; `core` always comes first, since a header with an empty value is dropped by libcurl
	 */
	static HEADER_PLATFORMS = 'X-Shield-Platforms';
	/**
	 * the ids of the rules the last pull left out (Ruleset's dropped), a comma list each pull sends while the stored
	 * ruleset names any: a door that knows it keeps what the site holds, any other ignores it
	 */
	static HEADER_DROPPED = 'X-Shield-Dropped';
	/**
	 * the ids of the stored rules whose pattern this host runs cut (cutRules()), a comma list each pull sends while the
	 * stored ruleset holds any, at most DROPPED_MAX: codesafe says so on the rule
	 */
	static HEADER_CUT = 'X-Shield-Cut';
	/**
	 * what the host's own setup keeps from the kernel (hostSaid()), a comma list of HOST_WORDS each pull sends once one
	 * was seen: codesafe says so on the site's rules
	 */
	static HEADER_HOST = 'X-Shield-Host';
	/** what standing() says of the rules a kernel holds */
	static HOLDS = 'held';
	static HOLDS_BLOCKING = 'blocking-only';
	static HOLDS_NONE = 'none';
	static HOLDS_UNREADABLE = 'unreadable';
	/** the machine that pulls (serverName()), so codesafe can say which of a project's services still asks */
	static HEADER_SERVER = 'X-Shield-Server';
	/** a request sent a body and the host handed the kernel none of it: the shield runs before the body parser */
	static HOST_BODY_NOT_HANDED = 'body-not-handed';
	/** the words X-Shield-Host names, each with what the host's log is told once */
	static HOST_WORDS = {
		[Kernel.HOST_BODY_NOT_HANDED]: 'a request sent a body and the host handed the shield none of it: mount the shield after the body parser '
			+ '(express.json(), express.urlencoded(), koa-body), else no body or json: rule reads a body',
	};
	
	static PLATFORM_CORE = 'core';
	/** the project's ruleset version, one value whatever kinds a kernel reads — what nudge() compares */
	static HEADER_VERSION = 'X-Shield-Version';
	/** the response header a host hands the decoy's path in (bait()), in the style of a framework's debug link */
	static HEADER_BAIT = 'X-Debug-Link';
	/** what the decoy's word is keyed over (decoyWord()), and how many characters of the digest it is */
	static DECOY_WORD = 'codesafe-decoy-word-v1';
	static DECOY_WORD_LENGTH = 16;
	/** what a bait's suffix is keyed over, before the address and the hour (decoySuffix()) */
	static DECOY_SUFFIX = 'codesafe-decoy-suffix-v1';
	/**
	 * the suffix's length: with the word 23 hex digits. A path segment of 24 or more reads as a token to the senders
	 * and to codesafe, which store `[redacted]` in its place, and the touch could not be told
	 */
	static DECOY_SUFFIX_LENGTH = 7;
	/** what stands before the decoy's word in a path a host shows, under the host's own folder */
	static DECOY_FOLDER = '/_debug/';
	/** the methods whose answer a page cache may keep and hand to another caller: no bait below status 400 */
	static BAIT_KEPT_METHODS = ['GET', 'HEAD'];
	static PULL_OFF = 'off';
	static PULL_SKIPPED = 'skipped';
	static PULL_LOCKED = 'locked';
	static PULL_FRESH = 'fresh';
	static PULL_UNCHANGED = 'unchanged';
	static PULL_REFUSED = 'refused';
	static PULL_FAILED = 'failed';
	/** the rule the counting's heartbeat is an `entry` of, once per request it ran on: rule 0, the threat addresses' */
	static HEARTBEAT = Ruleset.THREAT_RULE;
	/** the rollup field prefix of each counted outcome (hits()) */
	static HIT_FIELDS = {'so:': 'observe', 'sb:': 'block', 'se:': 'entry', 'sm:': 'match', 'sa:': 'authed', 'sp:': 'spared',
		'su:': 'unread'};
	
	#ruleset;
	#rulesetRead = false;
	/** whether the last #rewrite() failed to store its change: the record's lock held past the wait or taken over, the store refusing it, the record changing under each try, an error */
	#notStored = false;
	#timer = null;
	/** whether the host's log was told of a request read with more modules than its Facts named (#readable()): once per kernel */
	#misread = false;
	/** whether the host tells who is signed in (callerTold()); null = nothing said */
	#callerTold = null;
	/** whether the host tells it at a request's second look alone (callerTold()) */
	#callerLater = false;
	/** whether a second-look host says at the first look what a request carries to sign in by (callerTold()) */
	#callerCredential = false;
	/** whether the host tells which signed-in callers run the site (staffTold()) */
	#staffTold = false;
	/** what the host's setup keeps from the kernel, seen so far (hostSaid()) */
	#hostWords = new Set();
	/** the vouches asked whose write waits off the request (vouch()): session key => the second it was asked, in the order asked */
	#vouchQueue = new Map();
	/** whether a write of #vouchQueue is scheduled (#scheduleVouches()) */
	#vouchScheduled = false;
	
	/**
	 * @param {{url: string, key: string, store: Store, http?: (url: string, headers: object, timeoutMs: number) => Promise<{status: number, headers: object, body: string}>,
	 *   report?: (kind: string, message: string, extra: object) => any, log?: (line: string) => any, interval?: number, ceiling?: number, timeoutMs?: number,
	 *   platforms?: object[], sealKey?: string, callerTold?: boolean|null}} options
	 *   platforms the platform modules loaded (isPlatform()): the rules in their words are kept at the pull; anything else is ignored,
	 *   and the host's log names it; sealKey the key the stored record is sealed under, for a layer that holds it without the API key —
	 *   derived from the API key when not given (sealKey()), which gives '' for none, and a kernel with '' reads no store; callerTold
	 *   whether the host tells who is signed in (callerTold()), for a kernel that pulls before its middleware is built or for a host's
	 *   own tick — null says nothing; ask the transport of a held request's question (hold()),
	 *   (url, headers, body, timeoutMs) => Promise<{status, body}>, fetch when not given; own the patterns a site added to its
	 *   sender, read when a question is written: () => ({names?: RegExp[], texts?: RegExp[]}), `names` asked of a parameter's
	 *   name, every match of `texts` gone (Hold.own()) — when not given, what codesafe-client.mjs holds in this process
	 *   (Hold.OWN_SHARED), none without it
	 */
	constructor({url, key, store, http = null, report = null, log = null, interval = Kernel.INTERVAL, ceiling = Kernel.CEILING, timeoutMs = Kernel.TIMEOUT_MS,
		platforms = [], sealKey = null, callerTold = null, ask = null, own = null}) {
		this.callerTold(callerTold);
		this.url = String(url ?? '').replace(/\/+$/, '');
		this.key = String(key ?? '');
		this.sealKey = typeof sealKey === 'string' ? sealKey : Kernel.sealKey(this.key);
		this.storeTier = store;
		this.http = http;
		// the host's transport for a held request's question (hold()); null = fetch
		this.asker = ask;
		// the site's own patterns for a question, as the host's sender holds them when asked (Hold.own()); null = none
		this.owner = own;
		this.reporter = report;
		this.logger = log;
		this.interval = interval;
		this.ceiling = ceiling;
		this.timeoutMs = timeoutMs;
		// a module named but not given (its word, say): its rules would be left out at the pull, and nothing else would tell
		if (Array.isArray(platforms) === false) {
			this.#log(`platforms: ${nameOf(platforms)} is no list, ignored`);
		}
		for (const entry of Array.isArray(platforms) ? platforms : []) {
			if (isPlatform(entry) === false) {
				this.#log(`platforms: ${nameOf(entry)} is no platform module, ignored`);
			}
		}
		/** the platform modules this kernel reads — what an adapter hands Facts too, so that a request is read in the words its rules were kept in */
		this.platforms = platformsOf(platforms);
	}
	
	store() {
		return this.storeTier;
	}
	
	/**
	 * What the host says it can tell of the caller, named at every pull after
	 * KINDS: true — it answers `authed` for every request (a site where
	 * nobody signs in answers false for all) — names KIND_CALLER, false — it
	 * cannot tell — names KIND_CALLER_UNKNOWN, and codesafe then serves the
	 * threat section to observe; null (or anything but a boolean) names
	 * nothing (a kernel driven directly). `later` says that a host that
	 * tells does so at a request's second look alone, and the pull names
	 * KIND_CALLER_LATER behind KIND_CALLER; `credential` that such a host
	 * says at the first look whether a request carries anything to sign in
	 * by, and the pull names KIND_CREDENTIAL behind that,
	 * KIND_CREDENTIAL_UNKNOWN where it does not. A host adapter sets it when
	 * it is built
	 */
	callerTold(told, later = false, credential = false) {
		this.#callerTold = typeof told === 'boolean' ? told : null;
		this.#callerLater = told === true && later === true;
		this.#callerCredential = credential === true;
		
		return this;
	}
	
	/**
	 * Whether the host tells which signed-in callers run the site (Facts' staff), named at every pull as KIND_STAFF.
	 * A host adapter sets it when it is built, or when its app first says so
	 */
	staffTold(told) {
		this.#staffTold = told === true;
		
		return this;
	}
	
	/**
	 * Something the host's own setup keeps from the kernel (HOST_WORDS: HOST_BODY_NOT_HANDED where an adapter saw a body
	 * sent and none handed): the host's log told once per kernel, and every pull after names it (HEADER_HOST). A word
	 * not in HOST_WORDS is ignored
	 */
	hostSaid(word) {
		if (Object.hasOwn(Kernel.HOST_WORDS, word) === false || this.#hostWords.has(word)) {
			return;
		}
		this.#hostWords.add(word);
		this.#log(Kernel.HOST_WORDS[word]);
	}
	
	/**
	 * The ids of the rules whose pattern this host runs cut, past what a request reads of a long value: a regex that
	 * holds a quantifier (RegexGate.width()), that V8 does not run in a line (RegexGate.lean()) and that V8's linear
	 * engine does not take or does not run here (`linear`, LINEAR_ENGINE) — a match rule's value, or a vpatch's regex or
	 * not_regex condition's, in a group too. A pattern that cannot be weighed names nothing
	 */
	static cutRules(rules, linear = LINEAR_ENGINE) {
		const cut = (value, ci) => {
			try {
				const weighs = Kernel.#weighs(String(value), ci);
				
				return weighs.linear === false && weighs.lean === false && (linear === false || Kernel.#linearRegex(String(value), ci, weighs.floor) === null);
			} catch {
				return false;
			}
		};
		const regex = (condition) => (condition?.test === 'regex' || condition?.test === 'not_regex') && cut(condition.value, condition.ci !== false);
		
		return rules.filter((rule) => (rule.op === 'regex' && cut(rule.value, rule.ci !== false))
			|| (Array.isArray(rule.conditions) && rule.conditions.some((entry) => (Array.isArray(entry?.[GROUP_ANY]) ? entry[GROUP_ANY] : [entry]).some(regex))))
			.map((rule) => rule.id);
	}
	
	/**
	 * what the pull names in X-Shield-Kinds: KINDS, the caller word when the host said one (callerTold()),
	 * KIND_CALLER_LATER behind it where the host tells at a second look alone, with KIND_CREDENTIAL or
	 * KIND_CREDENTIAL_UNKNOWN, and KIND_STAFF where it tells its staff (staffTold())
	 */
	kinds() {
		const staff = this.#staffTold ? `,${Kernel.KIND_STAFF}` : '';
		if (this.#callerTold === null) {
			return Kernel.KINDS + staff;
		}
		
		// a second-look host names one of the pair: a pull without it comes from a kernel that knows neither word
		const credential = this.#callerCredential ? Kernel.KIND_CREDENTIAL : Kernel.KIND_CREDENTIAL_UNKNOWN;
		const later = this.#callerLater ? `,${Kernel.KIND_CALLER_LATER},${credential}` : '';
		
		return Kernel.KINDS + ',' + (this.#callerTold ? Kernel.KIND_CALLER : Kernel.KIND_CALLER_UNKNOWN) + later + staff;
	}
	
	/**
	 * The seal key of an API key: an HMAC under the key over a fixed word,
	 * so a layer that holds it alone (the plugin's prepend, from its consent
	 * file) reads and verifies the store without the key that opens the
	 * door; '' for no key, which seals nothing a kernel reads
	 */
	static sealKey(apiKey) {
		const key = String(apiKey ?? '');
		
		return key === '' ? '' : createHmac('sha256', key).update('codesafe-shield-seal', 'utf8').digest('hex');
	}
	
	/**
	 * The project's decoy word: the head of an HMAC under the project's key over a fixed word, in lowercase hex. A path
	 * that holds it is one the site does not serve, and codesafe's rule for the project watches for it; '' for no key
	 */
	static decoyWord(apiKey) {
		const key = String(apiKey ?? '');
		const digest = key === '' ? '' : createHmac('sha256', key).update(Kernel.DECOY_WORD, 'utf8').digest('hex');
		
		return digest.slice(0, Kernel.DECOY_WORD_LENGTH);
	}
	
	/** the decoy's path as a robots answer disallows it, under the host's own folder; '' for no key */
	static decoyPath(apiKey) {
		const word = Kernel.decoyWord(apiKey);
		
		return word === '' ? '' : Kernel.DECOY_FOLDER + word;
	}
	
	/**
	 * What follows the decoy's word in the path handed to the caller at `ip` in the hour of `now` (unix seconds):
	 * the head of an HMAC under the project's key over the address (decoyAddress()) and the hour, so codesafe can
	 * tell which caller a path was handed to and nobody without the key can; '' for no key or what is no address
	 */
	static decoySuffix(apiKey, ip, now) {
		const key = String(apiKey ?? '');
		const address = Kernel.decoyAddress(ip);
		if (key === '' || address === '') {
			return '';
		}
		const hour = Math.trunc(now / 3600);
		const message = `${Kernel.DECOY_SUFFIX}\n${address}\n${hour}`;
		const digest = createHmac('sha256', key).update(message, 'utf8').digest('hex');
		
		return digest.slice(0, Kernel.DECOY_SUFFIX_LENGTH);
	}
	
	/**
	 * An address as the decoy's suffix reads it, in lowercase hex: the 4 bytes of a v4 one, also where it is written
	 * as a v6 one (`::ffff:`), the first 8 of any other v6 one, its /64; '' for what is no address
	 */
	static decoyAddress(ip) {
		const bytes = Kernel.pack(String(ip ?? '').trim());
		if (bytes === null) {
			return '';
		}
		const mapped = bytes.length === 16
			&& bytes[10] === 0xFF
			&& bytes[11] === 0xFF
			&& bytes.subarray(0, 10).every((byte) => byte === 0);
		const read = mapped ? bytes.subarray(12) : bytes.subarray(0, bytes.length === 4 ? 4 : 8);
		
		return Buffer.from(read).toString('hex');
	}
	
	/**
	 * The decoy's path to hand the caller of `facts` in a response header (HEADER_BAIT), under the host's own folder;
	 * null where none is handed: the consent is not active, the kernel holds no key, the caller is signed in or the
	 * host cannot tell, the address is none, the answer is a redirect, or it is a GET's or a HEAD's below status 400.
	 * A cache between the site and its visitors may keep a GET's or a HEAD's answer and hand it to another caller, so
	 * from 400 on such an answer carries the path every reader gets (decoyPath()), which says nothing of this caller;
	 * any other method's carries this caller's suffix after it, this hour's alone. `status` is the answer's, null
	 * while the host does not know it
	 */
	bait(facts, consent, status = null, now = null) {
		if (consent?.active?.() !== true || facts.callerKnown === false || facts.authed) {
			return null;
		}
		const known = Number.isInteger(status);
		const redirect = known && status >= 300 && status < 400;
		const at = now ?? Math.floor(Date.now() / 1000);
		// '' for no key or what is no address: no caller to hand a path to
		const suffix = redirect ? '' : Kernel.decoySuffix(this.key, facts.ip, at);
		if (suffix === '') {
			return null;
		}
		if (Kernel.BAIT_KEPT_METHODS.includes(String(facts.method).toUpperCase())) {
			return known === false || status < 400 ? null : Kernel.decoyPath(this.key);
		}
		
		return Kernel.decoyPath(this.key) + suffix;
	}
	
	/** what inside() calls an address: the machine itself, the network around it, or a cloud's own service for its machines */
	static INSIDE_LOOPBACK = 'loopback';
	static INSIDE_NETWORK = 'network';
	static INSIDE_METADATA = 'metadata';
	/** the names a cloud's metadata service answers by */
	static METADATA_NAMES = ['metadata', 'metadata.google.internal', 'metadata.goog', 'instance-data', 'instance-data.ec2.internal', 'metadata.tencentyun.com'];
	/** the addresses outside 169.254.0.0/16 a cloud's own service answers at: Alibaba's, Oracle's, Azure's */
	static METADATA_ADDRESSES = [1684301000, 3221225664, 2822734096];
	/** the longest host inside() reads: no name is longer */
	static INSIDE_HOST_MAX = 255;
	/** the names that answer the machine's own address, with every name below them */
	static LOOPBACK_NAMES = ['localhost', 'localtest.me', 'lvh.me', 'vcap.me'];
	/** the names that answer the address written into the name below them (10.0.0.1.nip.io, app-10-0-0-1.sslip.io) */
	static WRITTEN_NAMES = ['.nip.io', '.sslip.io', '.xip.io'];
	/** the endings of the names only an inside network answers */
	static INSIDE_ENDINGS = ['.local', '.internal', '.localdomain', '.lan', '.home', '.corp', '.intranet', '.svc', '.home.arpa'];
	/** the schemes beside the web's own that a fetch on a server follows to a host (insideUrl()): an app's own scheme names none */
	static FETCH_SCHEMES = ['gopher', 'dict', 'ldap', 'ldaps', 'tftp', 'sftp', 'smb', 'telnet'];
	/** the tests that read the whole of a value whatever their condition names (#passesOnce()) */
	static WHOLE_TESTS = ['has_markup', 'offsite', 'inside', 'cloud_metadata'];
	
	/**
	 * What kind of inside address a host is, as hostOf() reads one, by its spelling alone: INSIDE_METADATA for a
	 * cloud's own service for its machines (169.254.0.0/16, METADATA_ADDRESSES, fd00:ec2::/32, METADATA_NAMES),
	 * INSIDE_LOOPBACK for the machine itself (127.0.0.0/8, 0.0.0.0/8, ::1, ::, localhost and the names that answer
	 * it), INSIDE_NETWORK for the network around it (10/8, 172.16/12, 192.168/16, 100.64/10, fe80::/10, fc00::/7, a
	 * name of one label, a name with one of INSIDE_ENDINGS), '' for any other. An IPv4 address is read in every
	 * spelling a client takes (address4()), an IPv6 one that holds an IPv4 address by that address, a host written
	 * with percent signs decoded once. No resolver is asked: a public name that answers an inside address is none —
	 * the PHP twin's
	 */
	static inside(host) {
		const plain = Kernel.#plainHost(String(host));
		if (plain === '' || plain.length > Kernel.INSIDE_HOST_MAX) {
			return '';
		}
		if (plain[0] === '[') {
			const groups = plain.endsWith(']') ? Kernel.address6(plain.slice(1, -1)) : null;
			
			return groups === null ? '' : Kernel.#inside6(groups);
		}
		const address = Kernel.address4(plain);
		if (address !== null) {
			return Kernel.#inside4(address);
		}
		// a name: letters, digits, dashes and underscores between single dots, and no number last, which a client reads as an address
		const labels = plain.split('.');
		if (/^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*$/.test(plain) === false || /^(?:[0-9]+|0x[0-9a-f]*)$/.test(labels[labels.length - 1])) {
			return '';
		}
		if (Kernel.METADATA_NAMES.includes(plain)) {
			return Kernel.INSIDE_METADATA;
		}
		if (Kernel.LOOPBACK_NAMES.some((name) => plain === name || plain.endsWith(`.${name}`))) {
			return Kernel.INSIDE_LOOPBACK;
		}
		const written = Kernel.WRITTEN_NAMES.find((ending) => plain.endsWith(ending));
		if (written !== undefined) {
			const named = Kernel.#writtenAddress(plain.slice(0, -written.length));
			
			return named === null ? '' : Kernel.#inside4(named);
		}
		
		return labels.length === 1 || Kernel.INSIDE_ENDINGS.some((ending) => plain.endsWith(ending)) ? Kernel.INSIDE_NETWORK : '';
	}
	
	/** inside() for an address as a server hands a caller's, an IPv6 one without its brackets; a text that is no address is none */
	static insideAddress(ip) {
		const text = asciiLower(String(ip ?? ''));
		if (text.includes(':')) {
			const groups = Kernel.address6(text);
			
			return groups === null ? '' : Kernel.#inside6(groups);
		}
		const address = text.length > Kernel.INSIDE_HOST_MAX ? null : Kernel.address4(text);
		
		return address === null ? '' : Kernel.#inside4(address);
	}
	
	/** a host as a client reads it before it resolves the name: one written with percent signs decoded once, lower case */
	static #plainHost(host) {
		return asciiLower(host.includes('%') ? Facts.decodeOnce(host) : host);
	}
	
	/**
	 * An IPv4 address in lower case in any spelling a client takes, as a number; null for none: one to four parts
	 * between dots, each decimal, octal behind a 0 or hexadecimal behind 0x, the last filling the bytes the others
	 * leave (127.1, 0x7f000001, 017700000001, 2130706433) — the PHP twin's
	 */
	static address4(text) {
		const parts = String(text).split('.');
		if (parts.length > 4) {
			return null;
		}
		const numbers = [];
		for (const part of parts) {
			if (/^0x[0-9a-f]{0,8}$/.test(part)) {
				numbers.push(part.length === 2 ? 0 : Number.parseInt(part.slice(2), 16));
			} else if (/^0[0-7]{0,11}$/.test(part)) {
				numbers.push(Number.parseInt(part, 8));
			} else if (/^[1-9][0-9]{0,9}$/.test(part)) {
				numbers.push(Number(part));
			} else {
				return null;
			}
		}
		const last = numbers.pop();
		// every part but the last is one byte, and the last fills the bytes left
		if (numbers.some((number) => number > 255) || last >= 256 ** (4 - numbers.length)) {
			return null;
		}
		
		return numbers.reduce((address, number, at) => address + number * 256 ** (3 - at), last);
	}
	
	/**
	 * An IPv6 address in lower case as its eight groups, a zone behind `%` left out; null for none. `::` stands for
	 * one group or more, and an IPv4 address in four decimal parts may end it (::ffff:10.0.0.1) — the PHP twin's
	 */
	static address6(text) {
		const whole = String(text);
		const zone = whole.indexOf('%');
		const bare = zone === -1 ? whole : whole.slice(0, zone);
		if (bare.length < 2 || bare.length > 45 || /^[0-9a-f:.]+$/.test(bare) === false) {
			return null;
		}
		const halves = bare.split('::');
		if (halves.length > 2) {
			return null;
		}
		const head = Kernel.#groups6(halves[0], halves.length === 1);
		const tail = halves.length === 2 ? Kernel.#groups6(halves[1], true) : [];
		if (head === null || tail === null) {
			return null;
		}
		if (halves.length === 1) {
			return head.length === 8 ? head : null;
		}
		const gap = 8 - head.length - tail.length;
		
		return gap < 1 ? null : [...head, ...new Array(gap).fill(0), ...tail];
	}
	
	/** the groups one side of an IPv6 address's `::` holds; `last`: the address ends here, so an IPv4 address may end it. Null for none */
	static #groups6(half, last) {
		if (half === '') {
			return [];
		}
		const pieces = half.split(':');
		const groups = [];
		for (let at = 0; at < pieces.length; at++) {
			const piece = pieces[at];
			if (/^[0-9a-f]{1,4}$/.test(piece)) {
				groups.push(Number.parseInt(piece, 16));
				continue;
			}
			const four = last && at === pieces.length - 1 ? /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/.exec(piece) : null;
			const bytes = four === null ? [] : four.slice(1).map(Number);
			if (four === null || bytes.some((byte) => byte > 255)) {
				return null;
			}
			groups.push(bytes[0] * 256 + bytes[1], bytes[2] * 256 + bytes[3]);
		}
		
		return groups;
	}
	
	/** inside() for an IPv4 address as a number */
	static #inside4(address) {
		const first = Math.floor(address / 16777216);
		const second = Math.floor(address / 65536) % 256;
		if ((first === 169 && second === 254) || Kernel.METADATA_ADDRESSES.includes(address)) {
			return Kernel.INSIDE_METADATA;
		}
		if (first === 127 || first === 0) {
			return Kernel.INSIDE_LOOPBACK;
		}
		const network = first === 10
			|| (first === 172 && second >= 16 && second <= 31)
			|| (first === 192 && second === 168)
			|| (first === 100 && second >= 64 && second <= 127);
		
		return network ? Kernel.INSIDE_NETWORK : '';
	}
	
	/**
	 * inside() for an IPv6 address as its groups: by the IPv4 address it holds where it is one written as IPv6
	 * (::a.b.c.d, which :: and ::1 are, ::ffff:a.b.c.d, 64:ff9b::a.b.c.d), else by its own range
	 */
	static #inside6(groups) {
		const zeros = (count) => groups.slice(0, count).every((group) => group === 0);
		const mapped = zeros(5) && groups[5] === 0xffff;
		const translated = groups[0] === 0x64 && groups[1] === 0xff9b && groups.slice(2, 6).every((group) => group === 0);
		if (zeros(6) || mapped || translated) {
			return Kernel.#inside4(groups[6] * 65536 + groups[7]);
		}
		// the address range one cloud keeps for its own services
		if (groups[0] === 0xfd00 && groups[1] === 0xec2) {
			return Kernel.INSIDE_METADATA;
		}
		// fe80::/10 a link's own, fc00::/7 a site's own
		const network = (groups[0] >= 0xfe80 && groups[0] <= 0xfebf) || (groups[0] >= 0xfc00 && groups[0] <= 0xfdff);
		
		return network ? Kernel.INSIDE_NETWORK : '';
	}
	
	/**
	 * The IPv4 address a name holds before one of WRITTEN_NAMES, as a number; null for none: its last four parts
	 * between dots or dashes, or eight hexadecimal digits
	 */
	static #writtenAddress(head) {
		const parted = /(?:^|[.-])([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/.exec(head)
			?? /(?:^|[.-])([0-9]{1,3})-([0-9]{1,3})-([0-9]{1,3})-([0-9]{1,3})$/.exec(head);
		if (parted !== null) {
			const bytes = parted.slice(1).map(Number);
			
			return bytes.some((byte) => byte > 255) ? null : bytes[0] * 16777216 + bytes[1] * 65536 + bytes[2] * 256 + bytes[3];
		}
		const hex = /(?:^|[.-])([0-9a-f]{8})$/.exec(head);
		
		return hex === null ? null : Number.parseInt(hex[1], 16);
	}
	
	/**
	 * A host as two spellings of one address compare: an IPv4 address by its number, an IPv6 one by its groups, a
	 * name as it is, a host written with percent signs decoded once
	 */
	static hostKey(host) {
		const plain = Kernel.#plainHost(String(host));
		if (plain[0] === '[') {
			const groups = plain.endsWith(']') ? Kernel.address6(plain.slice(1, -1)) : null;
			
			return groups === null ? plain : `[${groups.map((group) => group.toString(16)).join(':')}]`;
		}
		const address = plain.length > Kernel.INSIDE_HOST_MAX ? null : Kernel.address4(plain);
		
		return address === null ? plain : `4:${address}`;
	}
	
	/**
	 * What kind of inside address (inside()) a value is a URL to, '' for none, read as offsite() reads one: a web
	 * scheme with or without its slashes, one of FETCH_SCHEMES with them, or two slashes alone. The request's own
	 * host is none — the PHP twin's
	 */
	static insideUrl(url, host) {
		const stripped = Kernel.#unbroken(String(url));
		let start = 0;
		let end = stripped.length;
		while (start < end && stripped.charCodeAt(start) <= 0x20) {
			start++;
		}
		while (end > start && stripped.charCodeAt(end - 1) <= 0x20) {
			end--;
		}
		const cleaned = stripped.slice(start, end);
		const scheme = /^([a-zA-Z][a-zA-Z0-9+.\-]*):([\s\S]*)$/.exec(cleaned);
		let authority = null;
		if (scheme !== null) {
			const name = asciiLower(scheme[1]);
			if (SPECIAL_SCHEMES.includes(name)) {
				authority = scheme[2].replace(/^[\/\\]+/, '');
			} else if (Kernel.FETCH_SCHEMES.includes(name) && /^[\/\\]{2}/.test(scheme[2])) {
				// two slashes open the authority and no more: a third begins the path
				authority = scheme[2].slice(2);
			}
		} else if (/^[\/\\]{2}/.test(cleaned)) {
			authority = cleaned.replace(/^[\/\\]+/, '');
		}
		const found = authority === null ? '' : Kernel.#authorityHost(authority);
		
		return found === '' || found === host ? '' : Kernel.inside(found);
	}
	
	/** the host a URL names, as #authorityHost() reads one: a URL with a web scheme, or one that begins with two slashes; '' for anything else */
	static urlHost(url) {
		const stripped = Kernel.#unbroken(String(url));
		let start = 0;
		let end = stripped.length;
		while (start < end && stripped.charCodeAt(start) <= 0x20) {
			start++;
		}
		while (end > start && stripped.charCodeAt(end - 1) <= 0x20) {
			end--;
		}
		const found = /^(?:(?:https?|ftp|wss?):[\/\\]*|[\/\\]{2,})([^\/\\?#]+)/i.exec(stripped.slice(start, end));
		
		return found === null ? '' : Kernel.#authorityHost(found[1]);
	}
	
	/**
	 * The marks one value carries, or null for none: `kinds` in Armed's words, the value itself, the host it names
	 * and the seconds it asks a database to sleep. Only the first Armed.VALUE_BYTES bytes are read. `seen.references`
	 * is how many character references the request's pass may still decode (markup()) and `seen.documents` how many
	 * bytes it may still read as GraphQL (Graphql.opens()); without `seen` a value alone is read whole
	 */
	static markOf(value, host, seen = null, roles = null) {
		const text = value.length > Armed.VALUE_BYTES ? value.slice(0, Armed.VALUE_BYTES) : value;
		const role = roles === null ? '' : Kernel.roleClaimed(text, roles);
		// most values hold none of the bytes a mark is written with
		if (Armed.MARK_BYTES.test(text) === false) {
			return role === '' ? null : {kinds: [Armed.MARK_ROLE], value, host: '', asked: 0, role};
		}
		const kinds = [];
		const quoted = /['"]/.test(text) && Armed.SQL_WORD.test(text);
		const marked = Kernel.markup(text, seen);
		// a GraphQL document with plain strings, read only for a mark it can answer: where its arguments open
		const opens = quoted || marked ? Graphql.opens(value, seen) : null;
		// its quotes are the document's own
		if (quoted && opens === null) {
			kinds.push(Armed.MARK_SQL);
		}
		const found = Armed.SLEEP.exec(text);
		const seconds = found === null ? 0 : Number(found[1] ?? found[2]);
		const asked = seconds >= 1 && seconds <= Armed.SLEEP_MAX ? seconds : 0;
		if (asked > 0) {
			kinds.push(Armed.MARK_SLEEP);
		}
		if (Armed.CLIMB.test(text)) {
			kinds.push(Armed.MARK_PATH);
		}
		// a wrapper is named with `://`: without one there is none to find
		if (text.includes('://') && Armed.WRAPPER.test(text)) {
			kinds.push(Armed.MARK_WRAPPER);
		}
		if (Armed.OBJECT.test(text)) {
			kinds.push(Armed.MARK_OBJECT);
		}
		// the name where its arguments open is an argument's and begins no link; a reference may write markup
		if (marked && (opens === null || text.includes('&') || Kernel.markup(Graphql.closed(text, opens)))) {
			kinds.push(Armed.MARK_MARKUP);
		}
		const url = Kernel.urlHost(text);
		const named = url === host ? '' : url;
		if (named !== '') {
			kinds.push(Armed.MARK_HOST);
		}
		if (role !== '') {
			kinds.push(Armed.MARK_ROLE);
		}
		
		return kinds.length === 0 ? null : {kinds, value, host: named, asked, ...(role === '' ? {} : {role})};
	}
	
	/**
	 * Whether a host a request named is one the inside witness speaks for once the app's call to it went out (Armed's
	 * reached()): an inside address, unless the caller's own address is one too — a caller in the network names its
	 * neighbours honestly
	 */
	static insideNamed(host, ip) {
		return Kernel.inside(host) !== '' && Kernel.insideAddress(ip) === '';
	}
	
	/**
	 * The role a value claims, of the roles a host told (Facts.rolesOf()): the name the value is, blanks around it
	 * passed over, or the one a `role… :` or `role… =` inside it is followed by; '' for none. Names are read without
	 * case, ASCII only
	 */
	static roleClaimed(text, roles) {
		if (text.length <= roles.longest + Armed.ROLE_BLANKS) {
			let from = 0;
			let to = text.length;
			while (from < to && Facts.HOST_BLANKS.includes(text[from])) {
				from++;
			}
			while (to > from && Facts.HOST_BLANKS.includes(text[to - 1])) {
				to--;
			}
			const alone = asciiLower(text.slice(from, to));
			if (roles.names.includes(alone)) {
				return alone;
			}
		}
		// a claim is written with one of the two
		const found = text.includes(':') || text.includes('=') ? roles.claim.exec(text) : null;
		
		return found === null ? '' : asciiLower(found[1]);
	}
	
	/**
	 * The marks a request's values carry: the string values of the query, the form and a JSON body, a body the
	 * kernel reads itself only where the request declares at most Armed.BODY_MAX bytes; Armed.VALUES_MAX values and
	 * Armed.MARKS_MAX marks at most, Armed.VISITS_MAX elements looked at in all, whatever they are, and
	 * Armed.REFERENCES_MAX character references decoded in all: a request without a mark costs what the caps let the
	 * pass visit, never what it sends. A form the host handed is a bag the
	 * engine lists whole before its first key is read, a hundred thousand fields in 20 ms: it is looked at unless
	 * the request declares more than Armed.FORM_MAX bytes or sends a body of no declared length
	 * (Transfer-Encoding, or HTTP/2, which needs none and is known by its pseudo-headers), so a listing
	 * stays under the fields that many bytes can name. Where the host told its administrators' roles (Facts' roles), a
	 * value or a key that names one is a mark too. Refuses and changes nothing
	 */
	static marksOf(facts) {
		const declared = facts.bodyBytes();
		const small = declared !== null && declared <= Armed.BODY_MAX;
		const json = small ? facts.json : null;
		// a body of no declared length: chunked, or over HTTP/2, whose requests carry pseudo-headers
		const streamed = facts.headers['transfer-encoding'] !== undefined || facts.headers[':method'] !== undefined;
		// a handed form goes by the size the request declares; one for a request that names no body at all is looked at
		const sized = declared === null ? streamed === false : declared <= Armed.FORM_MAX;
		const handed = facts.formHanded && sized;
		const bags = {
			query: facts.query,
			form: small || handed ? facts.form : {},
			// a document that is one string is a value without a name
			json: typeof json === 'string' ? {'': json} : json,
		};
		const host = facts.host();
		const marks = [];
		const seen = {values: 0, visits: 0, references: Armed.REFERENCES_MAX, documents: Armed.DOCUMENT_BYTES};
		for (const [bag, fields] of Object.entries(bags)) {
			if (typeof fields === 'object' && fields !== null) {
				Kernel.#marksIn(bag, fields, '', 1, host, marks, seen, facts.roles);
			}
		}
		
		return marks;
	}
	
	/**
	 * marksOf() for one bag or a list nested in it: every string value of at least Armed.NEEDLE_MIN bytes, named
	 * `bag:key.key`, the name kept only in the shape a report may carry (Armed.PARAM), else `?`. `seen.visits` counts
	 * every element looked at, in every bag of the request, and `seen.references` is how many character
	 * references the pass may still decode (markup()). A key that is one of `roles` claims the role whatever its
	 * value, a short one too: `capabilities[administrator]=1`
	 */
	static #marksIn(bag, fields, name, depth, host, marks, seen, roles = null) {
		// key by key: a bag of a hundred thousand fields is left at the cap, never listed whole
		for (const key in fields) {
			if (Object.hasOwn(fields, key) === false) {
				continue;
			}
			// a number, an empty list or a short string is a visit as a value read is: a body that holds no string ends
			// the pass at the cap too
			seen.visits++;
			if (seen.visits > Armed.VISITS_MAX || seen.values >= Armed.VALUES_MAX || marks.length >= Armed.MARKS_MAX) {
				return;
			}
			const value = fields[key];
			if (typeof value === 'object' && value !== null) {
				if (depth < Armed.DEPTH) {
					Kernel.#marksIn(bag, value, name === '' ? key : `${name}.${key}`, depth + 1, host, marks, seen, roles);
				}
				continue;
			}
			const keyed = roles !== null && key.length <= roles.longest && roles.names.includes(asciiLower(key)) ? asciiLower(key) : '';
			// a longer value is cut before it is turned into bytes: one character past the bytes read, so the cut splits no
			// character among them, and the value still counts as too long to be looked for whole
			const bytes = typeof value === 'string' ? toBytes(value.length > Armed.VALUE_BYTES ? value.slice(0, Armed.VALUE_BYTES + 1) : value) : '';
			if (bytes.length < Armed.NEEDLE_MIN && keyed === '') {
				continue;
			}
			seen.values++;
			const read = bytes.length < Armed.NEEDLE_MIN ? null : Kernel.markOf(bytes, host, seen, roles);
			// the key's claim beside what the value carries, or alone
			const mark = keyed === '' || read?.role !== undefined ? read
				: {kinds: [...(read?.kinds ?? []), Armed.MARK_ROLE], value: bytes, host: read?.host ?? '', asked: read?.asked ?? 0, role: keyed};
			if (mark !== null) {
				// the name is built for a marked value alone
				const path = name === '' ? key : `${name}.${key}`;
				marks.push({param: `${bag}:${Armed.PARAM.test(toBytes(path)) ? path : '?'}`, ...mark});
			}
		}
	}
	
	/** the ids of the watching rules a verdict holds: the rules that observed the request, a listed address and a rate rule left out, Armed.RULES_MAX at most */
	static #watching(verdict) {
		const ids = [];
		for (const one of [verdict, ...verdict.also]) {
			const counted = one.isPass() || one.isBlock() || one.isRate();
			if (counted || one.rule === null || one.rule.kind === Ruleset.KIND_THREAT) {
				continue;
			}
			const id = Number(one.rule.id);
			if (ids.includes(id) === false) {
				ids.push(id);
			}
		}
		
		return ids.slice(0, Armed.RULES_MAX);
	}
	
	/**
	 * The request armed, after it was judged: an Armed for the host's witnesses to speak to, or null. Armed is a
	 * request that was not refused, from a caller the host knows is not signed in, or is signed in and no staff (a
	 * member: Facts' staff false), that matched a watching rule or carries a mark (marksOf()). Null too where nothing
	 * could be reported: no active consent, no reporter. Judges and refuses nothing; never throws. `started` is when
	 * the request began, in milliseconds
	 */
	arm(facts, consent, verdict, started = null) {
		try {
			const silent = consent?.active?.() !== true || this.reporter === null;
			// a signed-in caller the host does not call a member is trusted, as before it told any
			const trusted = facts.authed && facts.staff !== false;
			if (silent || facts.callerKnown === false || trusted || verdict.isBlock()) {
				return null;
			}
			const rules = Kernel.#watching(verdict);
			const marks = Kernel.marksOf(facts);
			
			return rules.length === 0 && marks.length === 0 ? null : new Armed(marks, rules, started ?? Date.now(), facts.authed, facts.ip);
		} catch (error) {
			this.#log(`arm failed: ${error?.message}`);
			
			return null;
		}
	}
	
	/**
	 * What the witnesses of an armed request saw, reported once through the host's sender as Armed.KIND. A witness
	 * goes out once an hour for the same parameters and address and Armed.PER_HOUR times an hour in all, and
	 * Armed.PER_MINUTE reports a minute leave the process; a witness past its cap is left out, and a request none is
	 * left of is not reported. A request reported before (a witness spoke after its answer: Armed's later()) is
	 * reported again only for what is new, and what was told rides along without a cap. Whether a report went out;
	 * never throws
	 */
	landed(armed, facts, now = Math.floor(Date.now() / 1000)) {
		if (this.reporter === null || armed.spoke() === false) {
			return false;
		}
		try {
			for (const witness of armed.witnesses()) {
				if (armed.told(witness)) {
					continue;
				}
				const same = `landed:${createHash('sha256').update(`${facts.ip}|${armed.keyed(witness)}`, 'latin1').digest('hex').slice(0, 24)}`;
				const hour = `landed:${witness}:${Math.floor(now / Armed.HOUR)}`;
				// the same sight first, read alone: a repeat spends none of the hour's reports. A sight is kept only once it
				// has one of them, so the hour holds no more sights than reports, whatever a caller sends
				const room = this.storeTier.claimed(same, now) === false
					&& this.storeTier.within(hour, Armed.PER_HOUR, Armed.HOUR, now)
					&& this.storeTier.once(same, Armed.HOUR, now);
				if (room === false) {
					armed.drop(witness);
				}
			}
			if (armed.news() === false || this.storeTier.within(`landed:${Math.floor(now / 60)}`, Armed.PER_MINUTE, 60, now) === false) {
				return false;
			}
			this.reporter(Armed.KIND, Armed.MESSAGE, {...armed.extra(), ...Kernel.#requestOf(facts)});
			armed.sent();
			
			return true;
		} catch (error) {
			this.#log(`landed failed: ${error?.message}`);
			
			return false;
		}
	}
	
	/**
	 * Why an armed request would be held before the app runs it: it changes state (Hold.METHODS), and/or its path
	 * names a PHP script other than the front controller. An empty list: not held
	 */
	static holds(facts) {
		const why = Hold.METHODS.includes(String(facts.method).toUpperCase()) ? [Hold.WHY_METHOD] : [];
		const script = facts.scriptPath();
		const name = script.slice(script.lastIndexOf('/') + 1);
		const named = /\.php$/i.test(name) && name.toLowerCase() !== Hold.FRONT;
		
		return named ? [...why, Hold.WHY_SCRIPT] : why;
	}
	
	/**
	 * An armed request held before the app runs it. Where the ruleset's `hold` is not on, the site does not enforce
	 * or `refuses` is false, the request is only reported as one that would be held, and null comes back at once.
	 * Else codesafe is asked: a promise of a refusal or of null comes back, settled after `hold_wait` milliseconds at
	 * the latest, and only a signed refusal of this very question refuses (Hold.verdictOf()); anything else lets the
	 * request run, and after a question without a valid answer the process asks nothing for Hold.OFF seconds.
	 * `hold_minute` requests a minute a process are reported or asked about, one question waits at a time; past
	 * either the request runs and nothing is said. A request held at a second look takes the place it took at the
	 * first. Never throws, never rejects
	 */
	hold(armed, facts, consent, now = Math.floor(Date.now() / 1000), refuses = true) {
		try {
			const why = Kernel.holds(facts);
			// a request that only names another site's address is armed for the fetch witness and runs
			if (why.length === 0 || armed.holdable() === false || this.reporter === null || consent?.active?.() !== true) {
				return null;
			}
			const limits = facts.limits();
			const asks = limits.hold === true && consent.blocks?.() === true && refuses === true && this.key !== '' && this.#canAsk();
			// after a question nobody answered the process keeps quiet; a request that is only reported is not asked about
			if (asks && this.storeTier.claimed('hold:off', now)) {
				return null;
			}
			// what may be sent is settled before the minute is counted: a request not asked about takes no question's place
			let own = null;
			let fault = null;
			try {
				own = asks ? this.#ownFor(armed) : null;
			} catch (error) {
				fault = String(error?.message);
			}
			const counted = `${asks && own === null ? 'hold:unasked:' : 'hold:'}${Math.floor(now / 60)}`;
			// counted once: a second look that holds the request for what its body adds takes no other request's place
			if (armed.placed(counted) === false) {
				if (this.storeTier.within(counted, limits.hold_minute, 60, now) === false) {
					return null;
				}
				armed.placed(counted, true);
			}
			// said within the minute's count: a pattern that fails on every request fills no log
			if (fault !== null) {
				this.#log(`hold: a pattern of the site's own failed, nothing is asked: ${fault}`);
			}
			// who sent it, as a landed report says it: a caller not signed in, or a member
			const extra = {why, armed: armed.extra().armed, authed: armed.member(), ...(armed.member() ? {member: true} : {})};
			const question = own === null ? null : this.#questionOf(armed, facts, why, extra.armed.rules, now, own);
			// not asked: the hold is off here, no marked value may be sent, or a pattern of the site's own failed
			if (question === null) {
				this.reporter(Hold.KIND, Hold.MESSAGE_WOULD, {state: Hold.WOULD, ...extra, ...Kernel.#requestOf(facts)});
				
				return null;
			}
			const wait = limits.hold_wait;
			// one question at a time: the mark outlives the wait by a second
			const alone = Buffer.byteLength(question, 'utf8') <= Hold.QUESTION_MAX
				&& this.storeTier.once('hold:asking', Math.ceil(wait / 1000) + 1, now);
			if (alone === false) {
				return null;
			}
			const began = Date.now();
			
			return this.#ask(question, wait).then((verdict) => {
				this.storeTier.unclaim('hold:asking');
				const waited = Date.now() - began;
				// the wait is not the app's own time: the time witness reads the request without it
				armed.waited(waited);
				const state = {[Hold.REFUSE]: Hold.REFUSED, [Hold.PASS]: Hold.PASSED}[verdict] ?? Hold.FAILED;
				if (state === Hold.FAILED) {
					this.storeTier.once('hold:off', Hold.OFF, now);
				}
				try {
					this.reporter(Hold.KIND, Hold.MESSAGE_HELD, {state, ...extra, waited_ms: waited, ...Kernel.#requestOf(facts)});
				} catch (error) {
					this.#log(`hold failed: ${error?.message}`);
				}
				
				return state === Hold.REFUSED ? new Verdict(Verdict.BLOCK, null, '', Verdict.REASON_HOLD) : null;
			});
		} catch (error) {
			this.#log(`hold failed: ${error?.message}`);
			
			return null;
		}
	}
	
	/**
	 * Whether this kernel may put a question: by the host's own transport, or to a console whose URL names TLS. In the
	 * clear a question leaves for this machine alone (Hold.local()): it carries the project's key and a visitor's value.
	 * The PHP twin's canAsk() tells by the address a pull kept. Where the environment names a proxy the kernel's own
	 * transport asks nothing (Hold.proxied()), as the PHP twin: a site that reaches the network through one is not
	 * connected to past it
	 */
	#canAsk() {
		return typeof this.asker === 'function' || (Hold.proxied() === false && Hold.local(this.url) !== false);
	}
	
	/**
	 * The site's own patterns as its host holds them now (Hold.own()), for a request that may be asked about. Null where
	 * it may not: it has marks and none of their values may be sent (Armed's askable()). Throws where what the host
	 * handed over is no list of patterns, or one of them failed or ran long: nothing is asked then either
	 */
	#ownFor(armed) {
		// anything but a function here is a fault of the host's: the call throws and nothing is asked
		const given = this.owner ?? globalThis[Hold.OWN_SHARED] ?? (() => ({}));
		const own = Hold.own(given());
		const askable = own.names.length === 0 ? armed.askable() : Hold.bounded(() => armed.askable(own.names));
		
		return askable ? own : null;
	}
	
	/**
	 * The question about an armed request, written before the wait begins and within Hold.OWN_MS where the site has
	 * patterns of its own. Null where one of them failed or ran long: it is then not asked. Never throws
	 */
	#questionOf(armed, facts, why, rules, now, own) {
		try {
			const write = () => Hold.question(facts, why, {rules, marks: armed.asked(own)}, randomBytes(16).toString('hex'), now, own, armed.member());
			
			return own.names.length + own.texts.length === 0 ? write() : Hold.bounded(write);
		} catch (error) {
			this.#log(`hold: a pattern of the site's own failed, nothing is asked: ${error?.message}`);
			
			return null;
		}
	}
	
	/**
	 * A question put to codesafe and its verdict (Hold.verdictOf()): one POST with the project's key, given up after
	 * `waitMs` whatever the transport does; null for no valid answer. Never rejects
	 */
	async #ask(question, waitMs) {
		let timer = null;
		try {
			const headers = {'X-Codesafe-Key': this.key, 'X-Console-Key': this.key, 'Content-Type': 'application/json', 'Accept': 'application/json'};
			const post = typeof this.asker === 'function' ? this.asker : Kernel.post;
			const late = new Promise((resolve) => {
				timer = setTimeout(() => resolve(null), waitMs);
			});
			const response = await Promise.race([Promise.resolve(post(`${this.url}${Hold.DOOR}`, headers, question, waitMs)).catch(() => null), late]);
			const answer = typeof response?.body === 'string' ? response.body : '';
			
			return Hold.verdictOf(Hold.key(this.key), question, Number(response?.status ?? 0), answer);
		} catch {
			return null;
		} finally {
			clearTimeout(timer);
		}
	}
	
	/** the connection a question went by, kept for the next: {socket, origin, use}. Nothing outside this class holds it */
	static #waiting = null;
	
	/**
	 * The default transport of a question: one POST over a socket of the kernel's own, the request written and the answer
	 * read here (Hold.requestOf(), Hold.answerOf()). In the clear it connects to an address of this machine that the
	 * kernel names itself (Hold.machine()) and resolves no name; under TLS to the URL's host, the certificate checked
	 * under that name, and nothing is written before the handshake is accepted. fetch(), a dispatcher, the shared agents
	 * and http.request are not on its way: an application or a library may have sent each of them through a proxy. No
	 * redirect is followed. One limit over the whole exchange; never throws, never rejects
	 */
	static post(url, headers, body, timeoutMs) {
		return new Promise((resolve) => {
			let line = null;
			let timer = null;
			const done = (status, answer, keep = false) => {
				clearTimeout(timer);
				const used = line;
				line = null;
				if (used !== null) {
					used.use = null;
					keep ? Kernel.#keep(used) : used.socket.destroy();
				}
				resolve({status, body: answer});
			};
			try {
				const target = new URL(url);
				const way = Hold.wayTo(url);
				const sent = Hold.requestOf(target, {...headers, 'User-Agent': Kernel.USER_AGENT}, String(body));
				if (way === null || sent === null) {
					done(0, '');
					
					return;
				}
				const origin = `${target.protocol}//${target.host}`;
				timer = setTimeout(() => done(0, ''), timeoutMs);
				const attempt = (next, kept) => {
					let got = Buffer.alloc(0);
					let reached = kept !== null;
					const address = {host: way.hosts[next], port: way.port};
					// node:tls names the server in its greeting only where it is told the name
					const named = {...address, servername: way.name};
					const mine = kept ?? Kernel.#lineOf(origin, way.tls ? connectTls(named) : connectClear(address), way.tls);
					const read = (ended) => {
						const answer = Hold.answerOf(got, ended);
						if (answer !== null) {
							done(answer.status, answer.body, answer.kept);
						} else if (got.length > Hold.READ_MAX) {
							done(0, '');
						}
					};
					line = mine;
					mine.use = {
						ready: () => {
							reached = true;
							mine.socket.write(sent);
						},
						data: (piece) => {
							got = Buffer.concat([got, piece]);
							read(false);
						},
						// an end before any byte of an answer is a connection lost: its close says so
						end: () => got.length > 0 && read(true),
						lost: () => {
							mine.use = null;
							if (kept !== null && got.length === 0) {
								// the console closed the kept connection meanwhile: asked once more, on a new one
								attempt(0, null);
							} else if (reached === false && next + 1 < way.hosts.length) {
								// nothing takes a connection at this address of the machine: its next
								attempt(next + 1, null);
							} else {
								done(0, '');
							}
						},
					};
					if (kept !== null) {
						mine.socket.write(sent);
					}
				};
				attempt(0, Kernel.#taken(origin));
			} catch {
				done(0, '');
			}
		});
	}
	
	/**
	 * A connection of the kernel's own to the console at `origin`. What it says goes to the question using it (`use`);
	 * while none does, a byte closes it, and so does KEPT_MS of quiet
	 */
	static #lineOf(origin, socket, tls) {
		const line = {socket, origin, use: null};
		// under TLS the connection is ready once the certificate is accepted, not when the address answers
		socket.once(tls ? 'secureConnect' : 'connect', () => line.use?.ready());
		socket.on('data', (piece) => (line.use === null ? socket.destroy() : line.use.data(piece)));
		socket.on('end', () => line.use?.end());
		// an error is followed by the close, which says what was lost
		socket.on('error', () => null);
		socket.on('close', () => line.use?.lost());
		socket.on('timeout', () => socket.destroy());
		
		return line;
	}
	
	/**
	 * A connection whose answer ended cleanly waits for the next question: one at most. It keeps no process alive; a
	 * question using it does, by its limit
	 */
	static #keep(line) {
		Kernel.#waiting?.socket.destroy();
		Kernel.#waiting = line;
		line.socket.setTimeout(Hold.KEPT_MS);
		line.socket.unref();
	}
	
	/** the waiting connection, for a question to the console it leads to; one to another console is closed. Null for none */
	static #taken(origin) {
		const line = Kernel.#waiting;
		Kernel.#waiting = null;
		if (line === null || line.origin !== origin || line.socket.destroyed) {
			line?.socket.destroy();
			
			return null;
		}
		line.socket.setTimeout(0);
		
		return line;
	}
	
	/**
	 * The decoy's path for the app's robots answer, as `Disallow: <path>`: the same for every reader. An app served
	 * under a folder puts the folder before it; '' while the consent is not active
	 */
	decoy(consent) {
		return consent?.active?.() === true ? Kernel.decoyPath(this.key) : '';
	}
	
	/** the cached ruleset, read once until the next write; null = no store */
	ruleset() {
		if (this.#rulesetRead === false) {
			this.#rulesetRead = true;
			try {
				const read = Ruleset.fromRecord(this.storeTier.read(), this.sealKey, this.platforms);
				// a sealed record older than the one this kernel judged by (a copy put back into the file) never replaces it
				this.#ruleset = read !== null && this.#ruleset && read.olderThan(this.#ruleset) ? this.#ruleset : read;
			} catch {
				this.#ruleset = null;
			}
		}
		
		return this.#ruleset;
	}
	
	/** the machine's name as its rollups send it: 64 characters at most, a foreign one as `-`; '' for none */
	static serverName(name = null) {
		try {
			return (name ?? hostname()).replace(/[^A-Za-z0-9._-]/g, '-').slice(0, 64);
		} catch {
			return '';
		}
	}
	
	/**
	 * Whether this kernel holds rules, and since when, for a host that asks: its health check, its own watch. `state` is
	 * HOLDS; HOLDS_BLOCKING past the ceiling, when only what blocks still holds; HOLDS_NONE before the first pull and
	 * without a store, HOLDS_UNREADABLE for a refused record, a refused key or a contract this kernel does not know:
	 * under these two every request passes. `rules` are the ones judged by now, `blocking` how many of them block,
	 * `addresses` the listed ones, `pulled_at` the second codesafe last confirmed the ruleset, 0 for never. Read as a
	 * request reads it, no pull is asked for; the host's switches are its own to add. Never throws
	 */
	standing(now = Math.floor(Date.now() / 1000)) {
		const none = {state: Kernel.HOLDS_NONE, rules: 0, blocking: 0, addresses: 0, pulled_at: 0};
		try {
			const ruleset = this.ruleset();
			if (ruleset === null) {
				return none;
			}
			if (ruleset.usable === false) {
				return {...none, state: Kernel.HOLDS_UNREADABLE};
			}
			const stale = ruleset.isStale(now, this.ceiling);
			const judged = stale ? ruleset.current(now).pastCeiling(now) : ruleset.current(now);
			
			return {
				state: stale ? Kernel.HOLDS_BLOCKING : Kernel.HOLDS,
				rules: judged.rules.length,
				blocking: judged.rules.filter((rule) => Ruleset.blocks(rule.mode)).length,
				addresses: Object.keys(judged.threats?.addresses ?? {}).length,
				pulled_at: ruleset.fetchedAt,
			};
		} catch {
			return none;
		}
	}
	
	/**
	 * The verdict on a request an adapter could not read: a refusal, under the first rule that would block it, where
	 * the consent blocks and the usable ruleset holds a match rule or a vpatch that blocks — what the request carried
	 * is not known, so no such rule may be passed by — else null, a pass. Never throws
	 */
	unreadable(consent) {
		try {
			const ruleset = this.ruleset();
			const rule = ruleset?.usable === true && consent?.blocks?.() === true
				? ruleset.rules.find((one) => Ruleset.isRate(one) === false && Ruleset.blocks(one.mode)) : undefined;
			
			return rule === undefined ? null : new Verdict(Verdict.BLOCK, rule, '', Verdict.REASON_UNREAD);
		} catch {
			return null;
		}
	}
	
	/**
	 * The request as this kernel reads it: never with fewer platform modules than it pulled for. Facts an adapter built
	 * without some of the kernel's — none given, or a module's word where the module was meant — are read with them too,
	 * else a rule kept for a module reads as unreadable and passes the request unreported; the host's log says so once
	 * per kernel
	 */
	#readable(facts) {
		const given = facts.platforms.map((platform) => platform.name());
		const missing = this.platforms.filter((platform) => given.includes(platform.name()) === false);
		if (missing.length === 0) {
			return facts;
		}
		if (this.#misread === false) {
			this.#misread = true;
			this.#log(`a request came without the platform modules ${missing.map((platform) => platform.name()).join(',')}, read with the kernel's: hand Facts kernel.platforms`);
		}
		
		return facts.withPlatforms([...facts.platforms, ...missing]);
	}
	
	/**
	 * pass when consent says so, without a store (forcing the next pull), on
	 * an unknown contract, past the ceiling; a listed threat address the
	 * section blocks is refused before any rule (held, as an unanswered vpatch
	 * is, when the host cannot tell the caller). Then every MATCH and VPATCH
	 * rule, in the door's order, blocking first: the first that blocks on a
	 * match (set to block AND enforce, a vpatch's who and nonce answered) is
	 * the verdict at once; the first that refuses what it could not read
	 * whole is kept and judgement goes on, so a later rule's match is the
	 * verdict and the refusal only when none matched; one that would block
	 * but could not be answered is held, an observe unless a later rule
	 * blocks; one that observes is kept, and judgement goes on. Then, unless
	 * a rule refused, every RATE rule whose predicate matches counts the
	 * request, a held one too, so a hold never lets a flood through
	 * uncounted: the first past its limit that blocks is the verdict, a 429
	 * that drops what observed before it — a refused request is one report;
	 * one that only observes is kept. A held verdict is the word when nothing
	 * refused, what observed beside it (`also`); else the verdict is the
	 * first rule kept, the others beside it, a listed address the section
	 * only observes last: the rules judge it first, so a blocking rule still
	 * blocks it and a rule's match is the rule's
	 */
	judge(facts, consent, now = Math.floor(Date.now() / 1000)) {
		return this.#decide(facts, consent, now, null);
	}
	
	/**
	 * The request judged again, for a caller the host could tell only after
	 * `first` (the WordPress adapter's held request): as judge(), except that
	 * the rate rules are not counted again where `first` counted them — their
	 * word is `first`'s
	 */
	rejudge(first, facts, consent, now = Math.floor(Date.now() / 1000)) {
		return this.#decide(facts, consent, now, first.rated ? first : null);
	}
	
	/**
	 * REFUSE_UNREAD as the ruleset the request is judged under lowers it (Facts' limits()): its section clears
	 * UNREAD_MATCH or UNREAD_UPLOAD, never another place — the PHP twin's refusing()
	 */
	static #refusing(facts) {
		const limits = facts.limits();
		const cleared = (limits.unread_match ? 0 : Kernel.UNREAD_MATCH)
			| (limits.unread_upload ? 0 : Kernel.UNREAD_UPLOAD);
		
		return Kernel.REFUSE_UNREAD & ~cleared;
	}
	
	/**
	 * judge()'s work; `counted` is an earlier verdict on this request whose
	 * judgement counted the rate rules already, whose rate verdicts stand in
	 * for counting them again
	 */
	#decide(facts, consent, now, counted) {
		try {
			if (consent.kill) {
				return Verdict.pass('kill');
			}
			if (consent.detect === false) {
				return Verdict.pass('detect off');
			}
			let ruleset = this.ruleset();
			// no ruleset (and below, one past the ceiling): pass, and have the next tick pull
			if (ruleset === null) {
				this.storeTier.forcePull();
				
				return Verdict.pass('no ruleset');
			}
			if (ruleset.usable === false) {
				return Verdict.pass(ruleset.isRefused() ? 'refused store' : 'unknown contract');
			}
			// a rule past its expiry is not judged, and one this site stepped back only observes
			ruleset = ruleset.current(now);
			// past the ceiling the blocking rules hold, each until its expiry, and every request asks for a pull until one renews them
			if (ruleset.isStale(now, this.ceiling)) {
				this.storeTier.forcePull();
				ruleset = ruleset.pastCeiling(now);
				if (ruleset.rules.length === 0) {
					return Verdict.pass('ceiling');
				}
			}
			facts = this.#readable(facts);
			// what the ruleset lowers holds for every rule read from here on
			facts.limitWith(ruleset.limits);
			// a blocking vpatch the host could not answer, observing unless a later rule blocks
			let held = null;
			// a listed address the section only observes: beside the rules' word, the verdict when no rule matched
			let observed = null;
			// the rules that matched in observe, in the order judged: the first is the verdict when nothing blocks or is held
			const seen = [];
			// the first refusal of what a rule could not read whole: judgement goes on, so a later rule's match is
			// the verdict and names what the padding hid; it stands when no rule matched
			let refusal = null;
			// a listed address the section blocks is refused before any rule
			const threat = Kernel.#threatened(ruleset, facts);
			if (threat !== null) {
				const blocks = Ruleset.blocks(threat.mode) && consent.blocks();
				if (blocks && facts.known().callerKnown) {
					return new Verdict(Verdict.BLOCK, threat, facts.ip);
				}
				if (blocks === false) {
					// observed only: the rules judge it first, or a blocking vpatch would never block the address most likely to attack
					observed = new Verdict(Verdict.OBSERVE, threat, facts.ip);
				} else {
					// a caller the host cannot tell may be signed in: held, and a rule after it may still block
					held = new Verdict(Verdict.OBSERVE, threat, facts.ip, Verdict.REASON_UNANSWERED);
				}
			}
			// the rate rules count every request no rule refused, a held one too: judged after the loop
			const rates = [];
			const [subs, unread, failed] = Kernel.#subsFor(ruleset.rules, facts);
			// the blocking rules first, whatever order they were served in: their tests read an upload before an observing one spends the budget
			for (const rule of Kernel.#blockingFirst(ruleset.rules)) {
				if (Ruleset.isRate(rule)) {
					rates.push(rule);
					continue;
				}
				if (Ruleset.isVpatch(rule)) {
					const judged = Kernel.#vpatchJudged(rule, facts, consent, subs, unread, failed, held, seen, ruleset.signIn);
					// a refusal of what it could not read whole is kept, and judgement goes on
					if (judged.block?.reason === Verdict.REASON_UNREAD) {
						refusal ??= judged.block;
					} else if (judged.block !== null) {
						return this.#offered(judged.block, facts, now);
					}
					held = judged.held;
					continue;
				}
				const {matched, unread: gaveUp, cut} = this.#matched(rule, facts);
				if (matched === null && gaveUp === false) {
					continue;
				}
				const blocks = Ruleset.blocks(rule.mode) && consent.blocks();
				// a pattern the engine cannot read whole here (a cut, a body past RAW_CAP): no entry point pins a match
				// rule, so it refuses where REFUSE_UNREAD names every place that left it unread, and says it read
				// nothing whole; elsewhere (the floor's cut) it observes as an unpinned vpatch does, held where it
				// would block, and a later blocking rule still blocks
				if (matched === null) {
					const refuses = blocks && cut !== 0 && (cut & ~Kernel.#refusing(facts)) === 0;
					const unreadVerdict = new Verdict(refuses ? Verdict.BLOCK : Verdict.OBSERVE, rule, '', Verdict.REASON_UNREAD);
					// kept as a vpatch's is, and judgement goes on
					if (refuses) {
						refusal ??= unreadVerdict;
						continue;
					}
					if (blocks) {
						held ??= unreadVerdict;
						continue;
					}
					seen.push(unreadVerdict);
					continue;
				}
				const verdict = new Verdict(blocks ? Verdict.BLOCK : Verdict.OBSERVE, rule, matched.slice(0, Kernel.MATCHED_MAX));
				if (verdict.isBlock()) {
					return this.#offered(verdict, facts, now);
				}
				seen.push(verdict);
			}
			// no rule matched: the first refusal of what was not read whole is the verdict, and no rate rule counts
			// a refused request
			if (refusal !== null) {
				return this.#offered(refusal, facts, now);
			}
			// a verdict held or not, the rate rules count the request and a blocking one refuses it: a hold never lets a flood pass
			// uncounted, and the counts go with the verdict, so a request judged again is not counted twice
			if (counted !== null) {
				// judged again: the rate rules counted this request already, their word is the earlier verdict's
				for (const earlier of [counted, ...counted.also]) {
					if (earlier.isRate() && earlier.isBlock()) {
						return earlier.with([], true);
					}
					if (earlier.isRate()) {
						seen.push(earlier.with([], true));
					}
				}
			} else {
				for (const rule of rates) {
					const verdict = this.#rated(rule, facts, consent, now);
					if (verdict === null) {
						continue;
					}
					// a refusal is the request's only report: what it matched in observe before is dropped
					if (verdict.isBlock()) {
						return verdict.with([], true);
					}
					seen.push(verdict);
				}
			}
			if (observed !== null) {
				seen.push(observed);
			}
			// what would block but could not be answered: observed, with every rule that matched in observe beside it
			if (held !== null) {
				return held.with(seen, true);
			}
			if (seen.length === 0) {
				return Verdict.pass('no match').with([], true);
			}
			
			return seen[0].with(seen.slice(1), true);
		} catch (error) {
			this.#log('judge failed open: ' + (error?.message ?? error));
			
			return Verdict.pass('exception');
		}
	}
	
	/**
	 * One vpatch judged over the request and its sub-requests (#decide(), routed()): {block} a block it decides; {held}
	 * the verdict held so far, this one where it would block but could not be answered and none is held already; an
	 * observe joins `seen` — the PHP twin's vpatchJudged()
	 */
	static #vpatchJudged(rule, facts, consent, subs, unread, failed, held, seen, signIn = null) {
		let hit = Kernel.patched(rule, facts);
		// whether the request itself, not one inside it, decided the hit: only it is judged again without the sign-in fields
		let own = hit !== null;
		for (const sub of subs) {
			// a sub-request (a batch's) reaches its route's handler as a request of its own; an answered hit wins,
			// and one read whole wins over one that was not, so a payload in a sub-request is named though the batch
			// was padded past a cut
			const settled = hit !== null
				&& hit.resolved
				&& hit.unread !== true;
			const subHit = settled ? null : Kernel.patched(rule, sub);
			// it replaces no hit; answered, an unanswered one; answered and read whole, an unread one
			const replaces = subHit !== null
				&& (hit === null || (subHit.resolved && (hit.resolved === false || subHit.unread !== true)));
			if (replaces) {
				hit = subHit;
				own = false;
			}
		}
		// sub-requests the kernel could not read may have reached the handler the rule names (a module's reaches()): past the
		// count the platform itself refuses (overflows()) the rule fails closed for this caller, the padded exploit refused and
		// not only logged; a body the kernel could not read refuses where REFUSE_UNREAD names its place
		if (hit === null && Kernel.reaches(rule, facts, unread)) {
			// past that count, or wherever REFUSE_UNREAD refuses a cut no entry pins, of a body the kernel read itself too
			const needs = Kernel.UNREAD_UNPINNED | (facts.jsonOwn ? Kernel.UNREAD_OWN : 0);
			const overflow = Kernel.overflows(facts, unread, failed) || (needs & ~Kernel.REFUSE_UNREAD) === 0;
			// whom the rule is for, as the caller the rule itself is judged as
			const who = overflow ? Kernel.#patchedNow({who: rule.who, conditions: []}, Kernel.callerOf(rule, facts)) : null;
			hit = {matched: '', resolved: who !== null && who.resolved, unread: overflow};
		}
		if (hit === null) {
			return {block: null, held};
		}
		const blocks = Ruleset.blocks(rule.mode) && consent.blocks();
		// decided on what was not read whole: the verdict says so, and the report after it
		const verdict = new Verdict(blocks && hit.resolved ? Verdict.BLOCK : Verdict.OBSERVE, rule, hit.matched.slice(0, Kernel.MATCHED_MAX),
			hit.unread === true ? Verdict.REASON_UNREAD : '');
		// what the host could not answer (who, a nonce) only observes — and a blocking rule after it may still block
		if (blocks && hit.resolved === false) {
			return {block: null, held: held ?? new Verdict(Verdict.OBSERVE, rule, verdict.matched, Verdict.REASON_UNANSWERED)};
		}
		// a machine's block steps aside for the sign-in form's own fields alone
		const aside = verdict.isBlock() ? Kernel.#asideFor(rule, facts, own, signIn) : '';
		if (verdict.isBlock() && aside === '') {
			return {block: verdict, held};
		}
		// an observe never ends judgement: every rule after it is heard too
		seen.push(aside === '' ? verdict : new Verdict(Verdict.OBSERVE, rule, verdict.matched, aside));
		
		return {block: null, held};
	}
	
	/**
	 * Why a machine's block that would refuse this request lets it pass, observed — '' where it refuses. Only a rule
	 * carrying a trial (Ruleset.trialOf()) steps aside; a person's block never does. REASON_SIGN_IN: the request
	 * signs in by the door's lists (signsIn()), was sent as GET or POST, and the rule, judged again without the sign-in
	 * form's own fields (Facts' without()), no longer holds — `own` says the request itself decided the hit, never a
	 * request inside it. Nothing else spares a request: a block a capable user may step back refuses until they confirm
	 * it (stepBack()) — the PHP twin's asideFor()
	 */
	static #asideFor(rule, facts, own, signIn) {
		if (Ruleset.trialOf(rule) === null) {
			return '';
		}
		const fields = signIn?.fields ?? [];
		if (own && fields.length > 0 && Kernel.SIGN_IN_METHODS.includes(facts.method.toUpperCase()) && Kernel.signsIn(signIn, facts)
			&& Kernel.patched(rule, facts.without(fields)) === null) {
			return Verdict.REASON_SIGN_IN;
		}
		
		return '';
	}
	
	/**
	 * A refusal's offer, kept in the sealed record for the host to show and a person it allows to confirm on its own
	 * screen (offers(), offersFor(), stepBack()): only for a rule whose trial names a capability, a request that says,
	 * as the browser sent it (Facts' sent(): never a batch item's own headers), Sec-Fetch-Site same-origin (OFFER_SITE),
	 * a Sec-Fetch-Mode of OFFER_MODES and a Sec-Fetch-Dest of OFFER_DESTS, from a browser session the host names (Facts'
	 * who) and vouched for (vouch()) — a link opened from a mail app or another site, an image or an `<object>` a page
	 * loads by itself and a session the host never proved make none. Its method (the one sent, as its UTF-8 bytes: the PHP twin's) and path are cut and escaped
	 * (#offerText()), whether it carried a query and a body kept as two booleans, never what, the names of the fields the
	 * rule read (#matchedOf()), the page it was sent from (#fromOf()), the session as its sha256 (#whoKey()). An unvouched
	 * session's refusal, and an offer the ruleset this request was judged by holds already,
	 * take no lock and read no body and no file (Ruleset's vouches(), withOffer()); else it is written as a step back is
	 * (#rewrite()). The refusal as it came, whatever the store does; never throws — the PHP twin's offered()
	 */
	#offered(verdict, facts, now) {
		try {
			const trial = Ruleset.trialOf(verdict.rule);
			const sent = facts.sent();
			const key = sent.who === null ? null : Kernel.#whoKey(sent.who);
			const stored = this.ruleset();
			// a vouch of this session whose write is still queued counts as written
			const queued = key === null ? undefined : this.#vouchQueue.get(key);
			const seen = stored === null || queued === undefined ? stored : stored.withVouch(key, queued);
			if (trial?.can === undefined || key === null || sent.headers['sec-fetch-site'] !== Kernel.OFFER_SITE
				|| Kernel.OFFER_MODES.includes(sent.headers['sec-fetch-mode']) === false
				|| Kernel.OFFER_DESTS.includes(sent.headers['sec-fetch-dest']) === false || seen === null || seen.vouches(key, now) === false) {
				return verdict;
			}
			const offer = {rule: verdict.rule.id, at: trial.at, who: key, method: Kernel.#offerText(toBytes(sent.method), Ruleset.OFFER_METHOD_MAX),
				path: Kernel.#offerText(Facts.bytes(sent.path()), Ruleset.OFFER_PATH_MAX), query: Facts.rawQuery(sent.sentUri()) !== '',
				// form fields, an upload, or body bytes the kernel reads
				body: Object.keys(sent.form).length > 0 || Object.keys(sent.files).length > 0 || (sent.body() ?? '') !== '', matched: Kernel.#matchedOf(verdict.rule),
				from: Kernel.#fromOf(sent), ts: now};
			if (seen.withOffer(offer, now) !== seen) {
				// the queued vouch first: a record without it keeps no offer of the session
				if (queued !== undefined) {
					this.flush();
				}
				this.#rewrite((fresh) => fresh.withOffer(offer, now), 'offer');
			}
		} catch (error) {
			this.#log('offer not stored: ' + (error?.message ?? error));
		}
		
		return verdict;
	}
	
	/**
	 * The record every process shares as seen (Store's shared()), the record a write goes onto, and its ruleset: the
	 * shared one, or — where that one fails its seal (a damaged file: Ruleset.sealHolds()) — the copy this process
	 * judges by (Store's read()), where that one reads: a write onto the record goes onto it and puts a sealed file back,
	 * and a host's screen lists its offers. A file whose seal fails is no record to any kernel, so nothing a file holds
	 * is written over. One sealed under this key that names another contract, dialect or modules is another kernel
	 * version's, read by the processes that run it: never written over from here (only a pull replaces it). The ruleset
	 * null where neither reads — the PHP twin's sharedRecord()
	 */
	#sharedRecord() {
		const seen = this.storeTier.shared();
		const ruleset = Ruleset.fromRecord(seen, this.sealKey, this.platforms);
		// another kernel version's valid record: two such processes would otherwise put their own copy back over each other's on every write
		if (ruleset !== null || seen === null || Ruleset.sealHolds(seen, this.sealKey)) {
			return [seen, seen, ruleset];
		}
		const own = this.storeTier.read();
		const judging = Ruleset.fromRecord(own, this.sealKey, this.platforms);
		
		return judging === null ? [seen, seen, null] : [seen, own, judging];
	}
	
	/**
	 * One change written onto the sealed record — an offer, a vouch, a step back, a dismissal: the record every process
	 * shares (#sharedRecord()) is read under the pull's lock and the record's (Store's hold()), `change` made on it, and
	 * written without the pull it may owe, one revision past it (Ruleset's after()), only while the store still holds the
	 * record of the seal it was read with — compared by that seal, never by a clock: a record another writer replaced
	 * meanwhile is read again, STEP_TRIES times, and the change goes onto it. False where nothing changed, the pull's
	 * lock is held, the record's is held past Store.LOCK_WAIT_MS or was taken over before the write (Store's holding()),
	 * the record does not read back, it changed under each try or the file did not take it (Store's write()) — the log
	 * names `what` for the record's lock, the last two and an error, and those leave #notStored true; `wait` is how long
	 * the record's lock is waited for (Store's hold()); never throws — the PHP twin's rewrite()
	 */
	#rewrite(change, what, wait = Store.LOCK_WAIT_MS) {
		this.#notStored = false;
		try {
			if (this.storeTier.lock() === false) {
				return false;
			}
			try {
				// held by another process past the wait: nothing is written, and the request goes on
				if (this.storeTier.hold(wait) === false) {
					this.#log(`${what} not stored: the record is locked`);
					this.#notStored = true;
					
					return false;
				}
				for (let attempt = 1; attempt <= Kernel.STEP_TRIES; attempt++) {
					// the record every process shares, never this process's older copy
					const [seen, , fresh] = this.#sharedRecord();
					const changed = fresh === null ? null : change(fresh);
					if (changed === null || changed === fresh) {
						return false;
					}
					// just before the write: a record another process wrote since the read is kept, and the change goes onto it
					if ((this.storeTier.shared()?.seal ?? null) === (seen?.seal ?? null)) {
						// a lock another process took over as stale is theirs: two holders never write at once
						if (this.storeTier.holding() === false) {
							this.#log(`${what} not stored: the record's lock was taken over`);
							this.#notStored = true;
							
							return false;
						}
						const written = this.storeTier.write(changed.after(fresh.revision).toRecord(this.sealKey), false);
						this.#rulesetRead = false;
						if (written === false) {
							this.#log(`${what} not stored: the store did not take the record`);
							this.#notStored = true;
						}
						
						return written;
					}
				}
				this.#log(`${what} not stored: the record changed under each of ${Kernel.STEP_TRIES} tries`);
				this.#notStored = true;
				
				return false;
			} finally {
				this.storeTier.release();
				this.storeTier.unlock();
			}
		} catch (error) {
			this.#log(`${what} not stored: ` + (error?.message ?? error));
			this.#notStored = true;
			
			return false;
		}
	}
	
	/**
	 * Browser session `who` — the host's token as Facts' who takes it — vouched for at `now`: the host proved it, and
	 * only a vouched session's refusal keeps an offer (#offered()). Kept in the sealed record as its sha256 for
	 * VOUCH_LIFE, at most VOUCHED_MAX sessions, the one vouched for longest ago leaving first (Ruleset's withVouch()). A
	 * session vouched for less than VOUCH_AGAIN ago on the ruleset this process judges by, or whose vouch waits in this
	 * process's queue, writes nothing. Else the vouch is queued and written off the request that asked it, every queued
	 * one in one write (#landVouches()): the request waits for no lock and no file. This process counts a queued vouch as
	 * written (#offered(), unvouch()); flush() writes the queue at once. A vouch the store did not take (#rewrite()'s
	 * #notStored: the record's lock held past LOCK_WAIT_MS or taken over, the store refusing the write, the record
	 * changing under each try, an error) is not asked again for VOUCH_AGAIN (Store's vouchFailed(): this process) — no
	 * lock, no file, one log line. True where the session is vouched for, or its vouch queued, once the call returns;
	 * false for a token that is none, no record, a vouch not taken within the hour and any error — no offer then. Never
	 * throws — the PHP twin's vouch(), which writes before it returns
	 */
	vouch(who, now = Math.floor(Date.now() / 1000)) {
		try {
			const key = Kernel.#whoKey(who);
			if (key === null || Number.isInteger(now) === false) {
				return false;
			}
			const stored = this.ruleset();
			// vouched for within the hour already, or queued by an earlier request: no lock, no file
			if ((stored !== null && stored.withVouch(key, now) === stored) || this.#vouchQueue.has(key)) {
				return true;
			}
			// a write the store did not take within the hour: not asked again (one ahead of the clock holds nothing)
			const failedAt = this.storeTier.vouchFailedAt(key);
			if (failedAt !== 0 && failedAt <= now && now < failedAt + Ruleset.VOUCH_AGAIN) {
				return false;
			}
			// no record to vouch onto, in this process nor in the store another process wrote: asked again on the next request
			if (stored === null && this.#sharedRecord()[2] === null) {
				return false;
			}
			this.#vouchQueue.set(key, now);
			this.#scheduleVouches(0, null);
			
			return true;
		} catch (error) {
			this.#log('vouch failed: ' + (error?.message ?? error));
			
			return false;
		}
	}
	
	/**
	 * The vouches queued off the requests (vouch()) written now, waiting for another process's lock up to LOCK_WAIT_MS
	 * as any write onto the record does: for a host whose process ends with its request (a command line, a function
	 * frozen once it answered) and before the record is read outside this kernel. True where every queued vouch is in
	 * the record once it returns, and where none was queued; false where one was not written (logged as vouch() says).
	 * Never throws
	 */
	flush() {
		return this.#landVouches(null);
	}
	
	/**
	 * A write of the queued vouches scheduled once: on the next turn of the event loop (setImmediate(): before the
	 * process may end), or `delay` ms later for one asked again (a timer that keeps no process alive); `until` the
	 * deadline the record's lock is waited for, null for one LOCK_WAIT_MS from the first ask
	 */
	#scheduleVouches(delay, until) {
		if (this.#vouchScheduled) {
			return;
		}
		this.#vouchScheduled = true;
		const run = () => {
			this.#vouchScheduled = false;
			this.#landVouches(until ?? Date.now() + Store.LOCK_WAIT_MS);
		};
		if (delay === 0) {
			setImmediate(run);
		} else {
			setTimeout(run, delay).unref?.();
		}
	}
	
	/**
	 * Every queued vouch written onto the record in one write (#rewrite()), the queue emptied: off a request, `until` the
	 * time past which another process's lock is no longer waited for — the record's lock is asked without a wait and
	 * asked again every LOCK_STEP_MS on a timer, so the event loop is free meanwhile, and a pull of this process holding
	 * the record puts the write off by LOCK_WAIT_MS; null for flush(), which waits as #rewrite() does. A write the store
	 * did not take is remembered for each session in it (Store's vouchFailed()); one with nothing to write onto (no
	 * record, another kernel version's) is dropped, asked again by the session's next vouch(). True where every vouch
	 * is in the record, false else and on any error (logged); never throws
	 */
	#landVouches(until) {
		if (this.#vouchQueue.size === 0) {
			return true;
		}
		try {
			if (until !== null) {
				// a pull of this process holds the record: asked again once it may be done
				if (this.storeTier.lock() === false) {
					this.#scheduleVouches(Store.LOCK_WAIT_MS, null);
					
					return false;
				}
				this.storeTier.unlock();
				// another process holds the record's lock: asked again shortly, never waited for on the event loop
				if (Date.now() < until && this.storeTier.hold(0) === false) {
					this.#scheduleVouches(Store.LOCK_STEP_MS, until);
					
					return false;
				}
			}
			const queued = [...this.#vouchQueue];
			this.#vouchQueue.clear();
			let held = false;
			const written = this.#rewrite((fresh) => {
				const vouched = queued.reduce((ruleset, [key, at]) => ruleset.withVouch(key, at), fresh);
				// another process vouched for each session within the hour
				held = vouched === fresh;
				
				return vouched;
			}, 'vouch', until === null ? Store.LOCK_WAIT_MS : 0);
			// never the pull's lock held for a moment, nor a store without a record: those are asked again on the next vouch
			if (written === false && held === false && this.#notStored) {
				for (const [key, at] of queued) {
					this.storeTier.vouchFailed(key, at);
				}
			}
			
			return written || held;
		} catch (error) {
			this.#log('vouch failed: ' + (error?.message ?? error));
			
			return false;
		}
	}
	
	/**
	 * Browser session `key` no longer vouched for, and every offer kept for it dropped, in one write (#rewrite()): for a
	 * host whose session ended (a logout) or that it no longer holds. `key` as offers() lists it: the sha256, in
	 * lowercase hex, of the session's token as Facts' who takes it. True where the record held a vouch or an offer of it
	 * and the store took the record without them; false where it held neither, for a `key` of any other shape (nothing
	 * read, no lock taken), and where it could not be written — no record, the pull's or the record's lock held, the
	 * store refusing it, an error (logged). A vouch of it still queued (vouch()) is dropped first, and counts as one the
	 * record held. Never throws — the PHP twin's unvouch()
	 */
	unvouch(key) {
		try {
			const sessionKey = Kernel.#sessionKeyOf(key);
			if (sessionKey === null) {
				return false;
			}
			// a session that ended is never vouched for by a write queued before it ended
			const queued = this.#vouchQueue.delete(sessionKey);
			
			return this.#rewrite((fresh) => fresh.withoutVouch(sessionKey), 'unvouch') || queued;
		} catch (error) {
			this.#log('unvouch failed: ' + (error?.message ?? error));
			
			return false;
		}
	}
	
	/**
	 * Every offer that holds at `now` (Ruleset's offerHolds()), whichever browser session it was kept for, oldest first:
	 * for a host that lets only a person who could switch the Shield off anyway confirm, and shows them every refusal of
	 * the site still open. Each row as offersFor()'s; its `key` names the session as the record keeps it, for stepBack()
	 * and dismiss() to take back. [] for none and on any error; never throws — the PHP twin's offers()
	 */
	offers(now = Math.floor(Date.now() / 1000)) {
		return this.#listed(null, now);
	}
	
	/**
	 * The offers kept for one browser session — `who`, the host's token as Facts' who takes it — that hold at `now`
	 * (Ruleset's offerHolds()), oldest first: for the host to show what was refused (method and path as the offer keeps
	 * them, whether it carried a query and a body, the names of the fields the rule read, the page it was sent from,
	 * when), the session's `key` as the record keeps it (a sha256 in hex: never the token), the capability the rule's
	 * trial asks for (`can`), and what the door names the rule by (`cve`, `finding`, as served: text to escape). [] for
	 * none, a token that is none, and on any error; never throws — the PHP twin's offersFor()
	 */
	offersFor(who, now = Math.floor(Date.now() / 1000)) {
		const key = Kernel.#whoKey(who);
		
		return key === null ? [] : this.#listed(key, now);
	}
	
	/** the offers that hold at `now` as offers() and offersFor() list them: of the session `key` alone, or of every session for null — the PHP twin's listed() */
	#listed(key, now) {
		try {
			// the record every process shares: the refusal may have been kept by another process than the one the screen runs in
			const ruleset = this.#sharedRecord()[2];
			if (ruleset === null) {
				return [];
			}
			
			return ruleset.offersHeld(now).filter((offer) => key === null || offer.who === key).map((offer) => {
				const rule = ruleset.ruleOf(offer.rule) ?? {};
				
				return {rule: offer.rule, at: offer.at, key: offer.who, method: offer.method, path: offer.path, query: offer.query, body: offer.body,
					matched: [...offer.matched], from: offer.from, ts: offer.ts, can: Ruleset.trialOf(rule)?.can ?? '',
					cve: typeof rule.cve === 'string' ? rule.cve : '', finding: typeof rule.finding === 'string' ? rule.finding : ''};
			});
		} catch (error) {
			this.#log('offers not read: ' + (error?.message ?? error));
			
			return [];
		}
	}
	
	/**
	 * A machine's block stepped back on this site because a person the host allows confirmed an offer of it on the
	 * host's own screen — the only way a block steps back. True only where `caller`, the confirming request as the host
	 * proved it (a Facts), is a caller the host told, signed in by a browser session the host checked (Facts' session
	 * true: a token or an API key confirms nothing) and holding the capability the rule's trial names (the host answers
	 * Facts' can(), and may answer by a stricter right of its own); and where an offer for rule `rule` under decision
	 * `at` holds in the record every process shares (Ruleset's offerHolds(): the rule still served as a block under that
	 * decision, not past its expiry, not stepped back) — the offer of the session `key` names, as offers() lists it, or
	 * without `key` the one of the caller's own session (Facts' who). The step back is then written into the sealed
	 * record and every offer of the rule dropped (#rewrite()), and reported as `stepped` (#reportStep()). False for
	 * anything else, a `key` of any other shape, a store that does not take it, and on any error; never throws — the PHP
	 * twin's stepBack()
	 */
	stepBack(rule, at, caller, now = Math.floor(Date.now() / 1000), key = null) {
		try {
			if (Number.isInteger(rule) === false || Number.isInteger(at) === false || (caller instanceof Facts) === false) {
				return false;
			}
			// the offer's own key as the host hands it back, or the caller's own session's
			const offerKey = key === null ? (caller.who === null ? null : Kernel.#whoKey(caller.who)) : Kernel.#sessionKeyOf(key);
			const can = Ruleset.trialOf(this.ruleset()?.ruleOf(rule) ?? null)?.can;
			if (offerKey === null || typeof can !== 'string' || caller.callerKnown === false || caller.authed === false || caller.session !== true
				|| caller.can(can) !== true) {
				return false;
			}
			let taken = null;
			const written = this.#rewrite((fresh) => {
				const held = fresh.ruleOf(rule);
				// the capability asked of the caller is the one the record serves under that decision
				if (Ruleset.trialOf(held)?.can !== can) {
					return fresh;
				}
				const steps = fresh.withSteps([held], now);
				for (const offer of fresh.offersHeld(now)) {
					// a record holding STEPPED_MAX step backs takes no other
					if (offer.rule === rule && offer.at === at && offer.who === offerKey && steps !== fresh) {
						taken = [held, offer];
						
						return steps.withoutOffers((one) => one.rule === rule);
					}
				}
				
				return fresh;
			}, 'step back');
			if (written === false || taken === null) {
				return false;
			}
			this.#reportStep(taken[0], taken[1], caller, now);
			
			return true;
		} catch (error) {
			this.#log('step back failed: ' + (error?.message ?? error));
			
			return false;
		}
	}
	
	/**
	 * The offer for rule `rule` of one browser session dropped — a person dismissed it on the host's screen: the session
	 * `key` names, as offers() lists it, or without `key` the one whose token is `who`; true where one was. Never throws —
	 * the PHP twin's dismiss()
	 */
	dismiss(rule, who = null, key = null) {
		try {
			const offerKey = key === null ? Kernel.#whoKey(who ?? '') : Kernel.#sessionKeyOf(key);
			
			return Number.isInteger(rule) && offerKey !== null && this.#rewrite((fresh) => fresh.withoutOffers((offer) => offer.rule === rule
				&& offer.who === offerKey), 'dismissal');
		} catch (error) {
			this.#log('dismissal failed: ' + (error?.message ?? error));
			
			return false;
		}
	}
	
	/**
	 * What an offer keeps of a browser session's token: its sha256, so the record holds no token a session could be taken
	 * over by and every one is JSON; null for a token that is none (Facts.WHO_MAX) — the PHP twin's whoKey()
	 */
	static #whoKey(who) {
		return typeof who !== 'string' || who === '' || Buffer.byteLength(who, 'utf8') > Facts.WHO_MAX ? null
			: createHash('sha256').update(who, 'utf8').digest('hex');
	}
	
	/** an offer's key as offers() lists it — a sha256 in lowercase hex — or null for anything else — the PHP twin's sessionKeyOf() */
	static #sessionKeyOf(key) {
		return typeof key === 'string' && /^[0-9a-f]{64}$/.test(key) ? key : null;
	}
	
	/**
	 * The fields a refusing rule read, as an offer keeps them — names, never a value: a match rule's `field`; a virtual
	 * patch's condition targets in their order, an `any` group's only where each of its conditions names the same one
	 * (which of them held is not known); each once, the first Ruleset.OFFER_FIELDS, cut and escaped as the offer's path
	 * (#offerText()) — the PHP twin's matchedOf()
	 */
	static #matchedOf(rule) {
		const vpatch = Ruleset.isVpatch(rule);
		const names = vpatch === false && typeof rule.field === 'string' ? [rule.field] : [];
		for (const condition of vpatch && Array.isArray(rule.conditions) ? rule.conditions : []) {
			const group = condition !== null && typeof condition === 'object' && Array.isArray(condition[GROUP_ANY]) ? condition[GROUP_ANY] : [condition];
			let target = null;
			for (const [at, one] of group.entries()) {
				const named = one !== null && typeof one === 'object' && typeof one.target === 'string' ? one.target : null;
				// a group whose conditions name different fields, or one that names none, names nothing
				if (named === null || (at !== 0 && named !== target)) {
					target = null;
					break;
				}
				target = named;
			}
			if (target !== null && names.includes(target) === false) {
				names.push(target);
			}
		}
		
		return names.slice(0, Ruleset.OFFER_FIELDS).map((name) => Kernel.#offerText(Facts.bytes(name), Ruleset.OFFER_NAME_MAX));
	}
	
	/**
	 * The page a refused request was sent from, as an offer keeps it: the path of its Referer — no query, no fragment, `/`
	 * for none — where the Referer is an http or https URL whose authority is the request's own Host header, ASCII case
	 * folded (no user part, the same port), cut and escaped as the offer's path (#offerText()); null for no Referer,
	 * another origin's and a request that names no host. A page of the site may name any of its own paths as its
	 * Referer: what this says is the page's word, shown, never checked — the PHP twin's fromOf()
	 */
	static #fromOf(sent) {
		const host = sent.headers.host;
		const referer = sent.headers.referer;
		const parts = typeof referer === 'string' ? /^https?:\/\/([^/?#]*)([^?#]*)/i.exec(referer) : null;
		if (typeof host !== 'string' || host === '' || parts === null || asciiLower(parts[1]) !== asciiLower(host)) {
			return null;
		}
		
		return Kernel.#offerText(Facts.bytes(parts[2] === '' ? '/' : parts[2]), Ruleset.OFFER_PATH_MAX);
	}
	
	/**
	 * A refused request's method or path as an offer keeps it, from its bytes (one char each): its first `max`, each
	 * outside printable ASCII written %XX, so every offer is JSON and shows no control or look-alike character, and `&`
	 * as %26, so no host's HTML escaping that keeps entities (`&rlm;`) shows one as the character it names — the PHP
	 * twin's offerText()
	 */
	static #offerText(bytes, max) {
		return bytes.slice(0, max).replace(/[^\x20-\x7E]|&/g, (byte) => `%${byte.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')}`);
	}
	
	/**
	 * The step back stepBack() wrote, through the host's sender as the one report that says who stepped it back:
	 * `shield_observe`, the message naming the refused request's method and path as the offer keeps them, the reason and
	 * the tag `stepped`, `stepped` the decision's second, `authed` the confirming caller's, the request the confirming
	 * one, and the refused request's own method and path again in `stepped_method` and `stepped_uri` (escaped ASCII,
	 * bounded as the offer keeps them): the request the report rides on is the confirmation, whose URI is the host's own
	 * screen. Never throws — the PHP twin's reportStep()
	 */
	#reportStep(rule, offer, caller, now) {
		if (this.reporter === null) {
			return;
		}
		try {
			const ruleset = this.ruleset();
			const stale = ruleset !== null && ruleset.usable && ruleset.isStale(now, this.ceiling);
			// codesafe's Shield\Alarm reads the rule id off the message's `shield rule N ` start
			this.reporter(Verdict.KIND_OBSERVE, `shield rule ${rule.id} stepped back ${offer.method} ${offer.path}`,
				{...Kernel.#commonOf(rule, '', Verdict.REASON_STEPPED, offer.at, [...(stale ? [Verdict.TAG_STALE] : []), Verdict.TAG_STEPPED],
					stale ? ruleset.fetchedAt : undefined, caller), authed: caller.authed, body_capped: false,
				...(Ruleset.isVpatch(rule) ? {who: String(rule.who ?? '')} : {}), stepped_method: offer.method, stepped_uri: offer.path});
		} catch (error) {
			this.#log('report failed: ' + (error?.message ?? error));
		}
	}
	
	/**
	 * A handler the host's app matched, judged by the vpatches that name a module's handler (Ruleset.framed()) alone, its
	 * sub-requests included: an adapter inside WordPress hands the route its REST server matched, at the dispatch
	 * (Facts' derived() with the module's options), which no reading of the URI can miss. judge()'s vpatch rules over
	 * those rules, blocking first; no threat section, no match rule and no rate rule: they read nothing a route changes
	 * and judge() judged them on the request as sent, whose rate rules count it once. The verdict says it counted no
	 * rate rule. Fails open as judge() does — the PHP twin's routed(); no Node adapter calls it
	 */
	routed(facts, consent, now = Math.floor(Date.now() / 1000)) {
		try {
			if (consent.kill) {
				return Verdict.pass('kill');
			}
			if (consent.detect === false) {
				return Verdict.pass('detect off');
			}
			let ruleset = this.ruleset();
			if (ruleset === null) {
				return Verdict.pass('no ruleset');
			}
			if (ruleset.usable === false) {
				return Verdict.pass(ruleset.isRefused() ? 'refused store' : 'unknown contract');
			}
			// a rule past its expiry is not judged, and one this site stepped back only observes
			ruleset = ruleset.current(now);
			// past the ceiling the blocking rules hold, each until its expiry
			if (ruleset.isStale(now, this.ceiling)) {
				ruleset = ruleset.pastCeiling(now);
			}
			facts = this.#readable(facts);
			// what the ruleset lowers holds for every rule read from here on
			facts.limitWith(ruleset.limits);
			// the ruleset's order, kept for its list (#blockingFirst()), with the rules this request's modules frame: a filter
			// keeps the order
			const rules = Kernel.#blockingFirst(ruleset.rules).filter((rule) => Ruleset.framed(rule, facts.platforms));
			let held = null;
			const seen = [];
			// the first refusal of what a vpatch could not read whole: the verdict when no later vpatch matched, as
			// in #decide()
			let refusal = null;
			const [subs, unread, failed] = Kernel.#subsFor(rules, facts);
			for (const rule of rules) {
				const judged = Kernel.#vpatchJudged(rule, facts, consent, subs, unread, failed, held, seen, ruleset.signIn);
				if (judged.block?.reason === Verdict.REASON_UNREAD) {
					refusal ??= judged.block;
				} else if (judged.block !== null) {
					return this.#offered(judged.block, facts, now);
				}
				held = judged.held;
			}
			if (refusal !== null) {
				return this.#offered(refusal, facts, now);
			}
			if (held !== null) {
				return held.with(seen, false);
			}
			
			return seen.length === 0 ? Verdict.pass('no match') : seen[0].with(seen.slice(1), false);
		} catch (error) {
			this.#log('routed failed open: ' + (error?.message ?? error));
			
			return Verdict.pass('exception');
		}
	}
	
	/** judge, count, report — the adapter turns a block into its own 403 or 429 */
	handle(facts, consent, now = Math.floor(Date.now() / 1000)) {
		return this.settle(this.judge(facts, consent, now), facts, consent, now);
	}
	
	/**
	 * A verdict counted and reported and the request's evidence tallied: what handle() does once judge() has spoken.
	 * For an adapter that judges a request twice (rejudge()) and settles it once, with the verdict that stands — the
	 * PHP twin's settle()
	 */
	settle(verdict, facts, consent, now = Math.floor(Date.now() / 1000)) {
		if (verdict.isPass() === false) {
			this.count(verdict, now);
			this.report(verdict, facts, now);
		}
		this.tally(facts, consent, now);
		
		return verdict;
	}
	
	/**
	 * The evidence counters of every vpatch the request reached (Kernel.tallied()), under the rules judge() reads by.
	 * With `counted` — what an earlier reading of the same request counted, a Map of rule id => outcomes — only the
	 * vpatches naming a module's handler (Ruleset.framed()) are tallied, for a handler the host's app matched (routed()),
	 * each outcome not counted already, `spared` and `unread` not for a rule it matched, and the heartbeat is not
	 * counted again: one request is one count. What was counted, a Map of rule id => outcomes; never throws — the PHP
	 * twin's tally()
	 */
	tally(facts, consent, now = Math.floor(Date.now() / 1000), counted = null) {
		const done = new Map();
		try {
			let ruleset = consent.kill || consent.detect === false ? null : this.ruleset();
			if (ruleset === null || ruleset.usable === false) {
				return done;
			}
			// on the rules judge() reads: none past its expiry
			ruleset = ruleset.current(now);
			// past the ceiling the counting runs on what judge() holds and stops with the last rule held: the heartbeat says
			// the kernel still judges; under it a ruleset without a rule counts as any other
			if (ruleset.isStale(now, this.ceiling)) {
				ruleset = ruleset.pastCeiling(now);
				if (ruleset.rules.length === 0) {
					return done;
				}
			}
			facts = this.#readable(facts);
			// what the ruleset lowers holds for every rule read from here on
			facts.limitWith(ruleset.limits);
			let rules = ruleset.rules;
			if (counted === null) {
				// the counting ran on this request: what codesafe weighs a vpatch's zero against
				this.storeTier.hit(Math.floor(now / 60), Kernel.HEARTBEAT, 'entry');
				done.set(Kernel.HEARTBEAT, ['entry']);
			} else {
				rules = rules.filter((rule) => Ruleset.framed(rule, facts.platforms));
			}
			for (const [id, counts] of Kernel.tallied(rules, facts)) {
				// a request an earlier reading matched is no request its rule let pass
				counts.spared = counts.spared && (counted?.get(id) ?? []).includes('match') === false;
				// nor one held only on what was not read whole: the earlier match counted it
				counts.unread = counts.unread && (counted?.get(id) ?? []).includes('match') === false;
				for (const [outcome, on] of Object.entries(counts)) {
					if (on && (counted?.get(id) ?? []).includes(outcome) === false) {
						this.storeTier.hit(Math.floor(now / 60), id, outcome);
						done.set(id, [...(done.get(id) ?? []), outcome]);
					}
				}
			}
		} catch {
			// counting is best-effort
		}
		
		return done;
	}
	
	/**
	 * What a request did to each vpatch, whether or not it decided the
	 * verdict: rule id => entry (every selecting entry held, Ruleset.selects();
	 * never for a rule with none), match (the rule held on what it read
	 * whole, who included, answered or not), authed (a match by a caller
	 * signed in or one the host cannot tell, who may be: the caller the rule
	 * was judged as, callerOf()), spared (no match, no hold on what was not
	 * read whole, and the request or a sub-request met the entry point read
	 * whole and passed with what the rule tests in it: #spared()) and unread
	 * (held only on what was not read whole, matched on nothing read) — for
	 * the rules it reached, matched, spared or held unread. A request counts
	 * once with its sub-requests (a batch's); sub-requests the kernel could
	 * not read hold what they may have reached unread (reaches()), never as
	 * an entry or a match
	 *
	 * @returns {Map<number, {entry: boolean, match: boolean, authed: boolean, spared: boolean, unread: boolean}>}
	 */
	static tallied(rules, facts) {
		const tally = new Map();
		const [subs, unread] = Kernel.#subsFor(rules, facts);
		const requests = [facts, ...subs];
		for (const rule of rules) {
			if (Ruleset.isVpatch(rule) === false) {
				continue;
			}
			const conditions = rule.conditions ?? [];
			const selecting = conditions.filter((entry) => Ruleset.selects(entry, facts.platforms));
			// what the rule tests beyond its entry point: a rule without any is never spared
			const tested = conditions.filter((entry) => Ruleset.selects(entry, facts.platforms) === false);
			// a method condition reads as patched() reads it for this rule
			const handled = Kernel.namesHandler(rule, facts);
			let entry = false;
			let matched = null;
			let spared = false;
			// whether the rule held a request on what was not read whole: a verdict, so nothing it let pass
			let heldUnread = false;
			asked: for (const request of requests) {
				// the entry point first: a request that misses it cannot match
				let whole = true;
				for (const condition of selecting) {
					const met = Kernel.held(condition, request, handled);
					if (met === null) {
						continue asked;
					}
					// met only by what the kernel did not read: no request the rule is known to have passed at its entry point
					whole = whole && met.unread !== true;
				}
				const hit = Kernel.patched(rule, request);
				// held on what was not read whole: neither honest traffic at the entry point nor a match as far as anyone knows
				if (hit !== null && hit.unread === true) {
					heldUnread = true;
					continue;
				}
				entry = entry || selecting.length > 0;
				// the caller the rule was judged as says whether it was signed in
				matched ??= hit === null ? null : Kernel.callerOf(rule, request);
				// asked once a request passed: one spared request or sub-request is the HTTP request's one count
				spared = spared || (hit === null && whole && tested.length > 0 && Kernel.#spared(rule, tested, request, handled));
			}
			// held as judge() holds it, on sub-requests the kernel could not read: no match as far as anyone knows
			if (matched === null && Kernel.reaches(rule, facts, unread)) {
				heldUnread = true;
			}
			// a request the rule matched or held anywhere in it is no request it let pass
			spared = spared && matched === null && heldUnread === false;
			// held on what was not read whole and matched on nothing read: counted apart, neither a match nor spared
			const unreadOnly = heldUnread && matched === null;
			const counted = entry
				|| matched !== null
				|| spared
				|| unreadOnly;
			if (counted) {
				tally.set(rule.id, {
					entry,
					match: matched !== null,
					authed: matched !== null
						&& (matched.authed || matched.callerKnown === false),
					spared,
					unread: unreadOnly,
				});
			}
		}
		
		return tally;
	}
	
	/**
	 * Whether a request a vpatch let pass speaks for what it tests (tallied()): the rule is for the caller it was judged
	 * as (callerOf()) — a caller its `who` lets pass says nothing of what it does to those it is for — and every entry it
	 * tests beyond its entry point (`tested`) was given a value to judge (#given()). It runs no test and no host check
	 * (its who is the answer patched() had), spends none of the budgets judging reads and reads no upload's bytes, so no
	 * verdict judged after it can differ — the PHP twin's spared()
	 */
	static #spared(rule, tested, facts, handled) {
		const caller = Kernel.callerOf(rule, facts);
		if (Kernel.#whoAnswer(String(rule.who ?? ''), caller) === null) {
			return false;
		}
		const stepped = [];
		for (const entry of tested) {
			// an entry that decodes is asked last: one not given before it ends the count without decoding
			if (Kernel.#stepped(entry)) {
				stepped.push(entry);
			} else if (Kernel.#given(entry, caller, handled) === false) {
				return false;
			}
		}
		
		return stepped.every((entry) => Kernel.#given(entry, caller, handled));
	}
	
	/** whether an entry has decode steps: a plain condition its own, a group any member's — the PHP twin's stepped() */
	static #stepped(entry) {
		return (Object.hasOwn(entry, GROUP_ANY) ? entry[GROUP_ANY] : [entry]).some((member) => (member?.decode ?? []).length > 0);
	}
	
	/**
	 * Whether a tested entry was given something to judge (#spared()): a plain condition a value that is not '', after
	 * its decode steps — the values patched() decoded, else decoded within the count's own bound (#decodedCounted()) — an
	 * upload test a file that is there (#uploaded()), its bytes never read; a group one member that does not select, as
	 * it names one payload in two places. A target the kernel did not read whole — a JSON body the host did not hand
	 * over, a module's target past its bounds, a value a decode step cut or the count could not decode — gives nothing;
	 * a parameter named past the pairs read of a query or a form (#cutInput()) gives nothing either — the PHP twin's given()
	 */
	static #given(entry, facts, handled) {
		if (Object.hasOwn(entry, GROUP_ANY)) {
			// a member that selects names where a request goes, not what it carries
			return entry[GROUP_ANY].some((member) => Ruleset.selects(member, facts.platforms) === false && Kernel.#given(member, facts, handled));
		}
		const target = String(entry.target ?? '');
		if (target.startsWith('file-content:')) {
			return Kernel.#uploaded(facts, target.slice('file-content:'.length));
		}
		try {
			const module = Ruleset.targetOf(target, facts.platforms);
			if ((target.startsWith('json:') && facts.jsonUnread) || (module !== null && typeof module.unread === 'function' && module.unread(target, facts) === true)) {
				return false;
			}
			// a parameter a site that reads more pairs may read otherwise gives nothing to count
			if (Kernel.#cutInput(target, facts)) {
				return false;
			}
			const steps = entry.decode ?? [];
			if (steps.length === 0) {
				// answered once per request and target: several rules may test one field
				return facts.kept(`filled:${handled ? 1 : 0}\0${target}`, () => Kernel.#filled(target, facts, handled));
			}
			let given = false;
			// read once per request for the count: each read of a field turns it into bytes again, and several rules may test one
			for (const value of facts.kept(`given:${handled ? 1 : 0}\0${target}`, () => Kernel.values(target, facts, handled))) {
				const [decoded, cut] = Kernel.#decodedCounted(value, steps, facts);
				// a value a step read only part of may hold what the rest would have been judged by
				if (cut) {
					return false;
				}
				given = given || decoded.some((one) => one !== '');
			}
			
			return given;
		} catch {
			// a module that throws reading a target gives nothing, and costs the request none of its other counts
			return false;
		}
	}
	
	/**
	 * Whether a target holds a value that is not '' (#given(), for an entry with no decode step): values() read no
	 * further than the first such value. A bag or a JSON body is walked until one, so a wildcard over a hundred thousand
	 * values costs the count one; a module's target, the path, the method and a header are read as values() hands them
	 * over — the PHP twin's filled()
	 */
	static #filled(target, facts, handled) {
		const at = target.indexOf(':');
		const prefix = at === -1 ? target : target.slice(0, at);
		const name = at === -1 ? '' : target.slice(at + 1);
		const leaf = Kernel.#filledLeaf;
		// a name with brackets a parser may have kept whole (`a[b]` one key, #reached()): a miss of the nested
		// walk is read as values() reads it
		const keyed = Kernel.#keyed;
		const flat = name.includes('[') ? null : false;
		// a keys target's keys a parser kept whole (`a[k]` beside `a`, keys()): likewise
		const flatKeys = name !== '' ? null : false;
		let own = null;
		// a query or a form with pairs kept holds values no walk of its fields reaches (#withKept()): read as values() reads it
		const kept = (Kernel.#readsQuery(target) && typeof facts.queryCut === 'object') || (Kernel.#readsForm(target) && typeof facts.formUnread === 'object');
		// a module reads its own targets first, as values() asks it first
		switch (Ruleset.targetOf(target, facts.platforms) === null && kept === false ? prefix : '') {
			case 'query': own = Kernel.#walksTo(facts.query, Kernel.segments(name), leaf) || flat; break;
			// the query's and the form's, then the request bag's: a value the bag shares with them is one of theirs already
			case 'request': own = Kernel.#walksTo(facts.query, Kernel.segments(name), leaf) || Kernel.#walksTo(facts.formFields(), Kernel.segments(name), leaf)
				|| (facts.request !== null && Kernel.#walksTo(facts.request, Kernel.segments(name), leaf))
				|| flat; break;
			case 'body': own = Kernel.#walksTo(facts.formFields(), Kernel.segments(name), leaf) || flat; break;
			case 'json': {
				const json = name === '' ? null : facts.json;
				own = json !== null && typeof json === 'object' && Kernel.#walksTo(json, name.split('.'), leaf);
				break;
			}
			case 'cookie': own = Kernel.#walksTo(facts.cookies, Kernel.segments(name), leaf) || flat; break;
			case 'file': own = Kernel.#walksTo(facts.files, Kernel.segments(name), leaf) || flat; break;
			case 'query-keys': own = Kernel.#walksTo(facts.query, Kernel.segments(name), keyed) || flatKeys; break;
			case 'body-keys': own = Kernel.#walksTo(facts.formFields(), Kernel.segments(name), keyed) || flatKeys; break;
			default: own = null;
		}
		if (own === null) {
			return Kernel.values(target, facts, handled).some((value) => value !== '');
		}
		
		// a sub-request's handler reads its batch's bags too, never the batch's JSON
		return own || (facts.outer !== null && prefix !== 'json' && Kernel.#filled(target, facts.outer, handled));
	}
	
	/**
	 * Whether a node the segments reach from `node` answers `found` (#walk()), walked until the first that does: a
	 * segment ending in `*`, or empty, takes every key with that prefix — the PHP twin's walksTo()
	 */
	static #walksTo(node, segments, found, at = 0) {
		if (at === segments.length) {
			return found(node);
		}
		if (node === null || typeof node !== 'object') {
			return false;
		}
		const segment = segments[at];
		if (segment !== '' && segment.endsWith('*') === false) {
			// a list's length is no key of it, as it is none of PHP's array
			return Object.hasOwn(node, segment) && (Array.isArray(node) === false || segment !== 'length') && Kernel.#walksTo(node[segment], segments, found, at + 1);
		}
		const prefix = segment.replace(/\*+$/, '');
		
		return Kernel.#someKey(node, (key) => key.startsWith(prefix) && Kernel.#walksTo(node[key], segments, found, at + 1));
	}
	
	/**
	 * whether a node holds a scalar that reads as a value that is not '' (#leaves(): true reads '1', false and null ''),
	 * looked for until the first — without recursion, as #leaves() walks
	 */
	static #filledLeaf(node) {
		const seen = new WeakSet();
		const pending = [node];
		while (pending.length > 0) {
			const one = pending.pop();
			if (one !== null && typeof one === 'object') {
				if (seen.has(one) === false) {
					seen.add(one);
					pending.push(...Object.values(one));
				}
				continue;
			}
			if (one === true || (one !== false && one !== null && one !== undefined && String(one) !== '')) {
				return true;
			}
		}
		
		return false;
	}
	
	/** whether a node is an object with a key that is not '' (keys()), looked for until the first */
	static #keyed(node) {
		return node !== null && typeof node === 'object' && Kernel.#someKey(node, (key) => key !== '');
	}
	
	/**
	 * Whether one of the keys Object.keys() gives answers `found`, asked until the first that does. A list's indexes are
	 * asked one at a time first, as for...in would list a hundred thousand of them before the first; its other keys, and
	 * any other object's, after
	 */
	static #someKey(node, found) {
		if (Array.isArray(node)) {
			for (let i = 0; i < node.length; i++) {
				// a hole is no key of it
				if (Object.hasOwn(node, i) && found(String(i))) {
					return true;
				}
			}
		}
		for (const key in node) {
			// an inherited key is none; a list's indexes answer as they did above
			if (Object.hasOwn(node, key) && found(key)) {
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * subRequests() for the rules a request is judged or counted by: a vpatch alone reads the requests inside one, so
	 * without one among them nothing reads the body for them, and none are found
	 */
	static #subsFor(rules, facts) {
		return rules.some((rule) => Ruleset.isVpatch(rule)) ? Kernel.subRequests(facts) : [[], [], []];
	}
	
	/**
	 * The requests inside this one that reach handlers of their own, as every platform module given reads them (a
	 * WordPress batch's), and the modules that could not read all of theirs
	 *
	 * @returns {[Facts[], object[]]}
	 */
	static subRequests(facts) {
		// read once per request: judge() and tally() share the sub-requests, and so what each of them read
		return facts.kept('subs', () => {
			const subs = [];
			const unread = [];
			// a module that throws reading them costs the vpatches they may reach, which fail closed (overflows()), never the request
			const failed = [];
			for (const platform of facts.platforms) {
				let found;
				let cut;
				try {
					[found, cut] = platform.subRequests(facts);
				} catch {
					[found, cut] = [[], true];
					failed.push(platform);
				}
				subs.push(...found);
				if (cut) {
					unread.push(platform);
				}
			}
			// each sub-request costs the work count its fixed part, judged by every rule whatever its conditions read
			facts.spendWork(subs.length * WORK_SUB);
			
			return [subs, unread, failed];
		});
	}
	
	/**
	 * whether sub-requests a module could not read (subRequests()) may have reached a vpatch — its own word, the one
	 * module that knows its handlers; one that throws answering may have
	 */
	static reaches(rule, facts, unread) {
		return unread.some((platform) => {
			try {
				return platform.reaches(rule, facts);
			} catch {
				return true;
			}
		});
	}
	
	/**
	 * whether the sub-requests a module could not read run past the count its platform itself refuses (overflows()),
	 * so a vpatch they may reach fails closed — as it does where a module threw reading them (`failed`) or asked how
	 * many there were
	 */
	static overflows(facts, unread, failed = []) {
		return failed.length > 0 || unread.some((platform) => {
			try {
				return platform.overflows(facts);
			} catch {
				return true;
			}
		});
	}
	
	/** each match of the request the sender is told of (#reported()) through the host's sender as a security event; never throws */
	report(verdict, facts, now = Math.floor(Date.now() / 1000)) {
		for (const one of Kernel.#reported(verdict)) {
			this.#reportOne(one, facts, now);
		}
	}
	
	/**
	 * The verdicts of one request that are reported: the verdict, then the
	 * other vpatches, then the other match rules, REPORTS_MAX in all — the
	 * vpatches' rows are what codesafe's promotion reads, the counters say
	 * the rest; every rate verdict after them, each behind its own once-a-
	 * window gate. A listed address is never reported
	 */
	static #reported(verdict) {
		const first = [];
		const vpatches = [];
		const matches = [];
		const rates = [];
		for (const [at, one] of [verdict, ...verdict.also].entries()) {
			// a listed address is counted, never reported, wherever it stands
			if (one.isPass() || one.rule === null || one.rule.kind === Ruleset.KIND_THREAT) {
				continue;
			}
			if (one.isRate()) {
				rates.push(one);
				continue;
			}
			// the verdict itself first, whatever its kind
			if (at === 0) {
				first.push(one);
				continue;
			}
			if (Ruleset.isVpatch(one.rule)) {
				vpatches.push(one);
				continue;
			}
			matches.push(one);
		}
		
		return [...[...first, ...vpatches, ...matches].slice(0, Kernel.REPORTS_MAX), ...rates];
	}
	
	/** one match through the host's sender as a security event; never throws */
	#reportOne(verdict, facts, now) {
		// a threat address is counted, never reported: the event would feed the
		// score that listed it, and the block would renew itself
		if (this.reporter === null || verdict.isPass() || verdict.rule === null || verdict.rule.kind === Ruleset.KIND_THREAT) {
			return;
		}
		try {
			const rule = verdict.rule;
			// a verdict on what was not read whole says so — `reason`, the tag codesafe's grid filters by — and names no match: the
			// value that pinned the handler is no payload, and an honest heavy save refused there must not read as an exploit
			const unread = verdict.reason === Verdict.REASON_UNREAD;
			// past the ceiling a report says so, with the second of the last good pull
			const ruleset = this.ruleset();
			const stale = ruleset !== null && ruleset.usable && ruleset.isStale(now, this.ceiling);
			// what left it unread where the request ran past its work count: `work` beside it
			const tags = [
				...(unread ? [Verdict.REASON_UNREAD] : []),
				...(unread && facts.workLeft() < 0 ? [Verdict.TAG_WORK] : []),
				...(stale ? [Verdict.TAG_STALE] : []),
			];
			// a verdict on what was not read whole names the body's size, which says whether it was too large to read
			const bytes = unread ? facts.bodyBytes() : null;
			// the trial's second a rule this site stepped back observes under
			const common = Kernel.#commonOf(rule, unread ? '' : fromBytes(Kernel.shown(rule, verdict.matched, facts)), verdict.reason,
				Number.isInteger(rule.stepped) ? rule.stepped : undefined, tags, stale ? ruleset.fetchedAt : undefined, facts);
			const path = fromBytes(facts.path()).slice(0, 200);
			if (verdict.isRate()) {
				// once per rule, key and window — the hits count every request past the
				// limit; never "refused" (codesafe's alarm reads that as a match rule)
				const key = Kernel.#rateKey(rule, facts);
				if (this.storeTier.once(`rate:${rule.id}:${key}`, Math.max(1, verdict.retryAfter), now) === false) {
					return;
				}
				this.reporter(Verdict.KIND_RATE, `shield rule ${rule.id} ${verdict.isBlock() ? 'limited' : 'over-limit'} ${facts.method} ${path} (${verdict.count}/${rule.rate.limit} per ${rule.rate.window}s)`,
					{...common, key: rule.rate.key, limit: rule.rate.limit, window: rule.rate.window, count: verdict.count, authed: facts.known().authed});
				
				return;
			}
			this.reporter(verdict.kind(), `shield rule ${rule.id} ${verdict.isBlock() ? 'refused' : 'observed'} ${facts.method} ${path}`,
				{...common, authed: Kernel.#reportedCaller(rule, facts).authed, body_capped: facts.bodyWasCapped(), ...(Ruleset.isVpatch(rule) ? {who: String(rule.who ?? '')} : {}),
					...(bytes === null ? {} : {body_bytes: bytes})});
		} catch (error) {
			this.#log('report failed: ' + (error?.message ?? error));
		}
	}
	
	/**
	 * What every report of one rule says beside its message (#reportOne(), #reportStep()): the rule, what it reads, its
	 * mode, what matched, why, the decision a step back holds under, the tags, the staleness, and the request — the PHP
	 * twin's extraOf() without the caller's keys, which follow it here
	 */
	static #commonOf(rule, matched, reason, stepped, tags, pulledAt, facts) {
		return {
			rule: rule.id,
			finding: typeof rule.finding === 'string' ? rule.finding : '',
			cve: typeof rule.cve === 'string' ? rule.cve : '',
			origin: typeof rule.origin === 'string' ? rule.origin : '',
			// a vpatch has no field or op: its conditions name what it reads, `who` whom
			field: Ruleset.isVpatch(rule) ? KIND_VPATCH : rule.field,
			op: Ruleset.isVpatch(rule) ? 'conditions' : rule.op,
			mode: rule.mode,
			matched,
			reason,
			...(stepped !== undefined ? {stepped} : {}),
			...(tags.length > 0 ? {tags} : {}),
			...(pulledAt !== undefined ? {pulled_at: pulledAt} : {}),
			// the request, in the reserved context keys codesafe-client hoists
			// (and scrubs: the uri through its url scrubber): codesafe's
			// reputation credits the event to the ip, as it does a PHP sender's,
			// and the host names the row. The ip only as Facts kept it: an
			// address, else nothing
			...Kernel.#requestOf(facts),
		};
	}
	
	/**
	 * The caller a report says matched: whom a vpatch was judged as (callerOf()), for any other rule — and a vpatch only a
	 * sub-request matched — the caller known for the request (Facts' known())
	 */
	static #reportedCaller(rule, facts) {
		return Ruleset.isVpatch(rule) && Kernel.patched(rule, facts) !== null ? Kernel.callerOf(rule, facts) : facts.known();
	}
	
	/**
	 * What a report says matched: the fragment, unless a secret could be
	 * it. Whoever serves the rules chooses what a rule reads, so a report is
	 * never how a request's secrets leave the host: a vpatch reading any
	 * cookie, a header or a parameter named like a secret, or a parameter by
	 * a wildcard name shows nothing; nor does a uri rule on a request whose
	 * query holds a secret-named parameter, nor a body rule on a body that
	 * holds one or that is read only raw. A name test alone would not do:
	 * a pattern cut to `wd=` reads the password behind `pwd=` all the same.
	 * The rule matched either way — only the report says less
	 */
	static shown(rule, matched, facts) {
		if (matched === '') {
			return '';
		}
		if (Ruleset.isVpatch(rule)) {
			for (const entry of Array.isArray(rule.conditions) ? rule.conditions : []) {
				const members = entry !== null && typeof entry === 'object' && Object.hasOwn(entry, GROUP_ANY)
					? (Array.isArray(entry[GROUP_ANY]) ? entry[GROUP_ANY] : []) : [entry];
				if (members.some((member) => member !== null && typeof member === 'object' && Kernel.secretTarget(String(member.target ?? '')))) {
					return '';
				}
			}
			
			return matched;
		}
		switch (rule.field) {
			case 'uri': return Kernel.#holdsSecret(facts.query) ? '' : matched;
			case 'body': return Kernel.#bodyShown(facts) ? matched : '';
			default: return matched;
		}
	}
	
	/** whether a target reads a secret's value: any cookie, a header or a parameter named like a secret, a parameter by a wildcard name, any module's named one */
	static secretTarget(target) {
		const at = target.indexOf(':');
		if (at === -1) {
			// every value of a body, a password's among them
			return target === TARGET_JSON_VALUES;
		}
		const name = target.slice(at + 1);
		const prefix = target.slice(0, at);
		switch (prefix) {
			case 'cookie': return true;
			case 'header': return Kernel.secretName(name);
			case 'query':
			case 'body':
			case 'request':
			case 'json':
			case 'file': return name.includes('*') || Kernel.secretName(name);
			// a module's named target (`xmlrpc:2`) may be a password by its place alone
			default: return TARGET_PREFIXES.includes(prefix) === false;
		}
	}
	
	/** whether a name, or one segment of it (`opts[api_key]`, `account.password`), is a secret's */
	static secretName(name) {
		return [name, ...name.split(/[[\].]+/)].some((segment) => Kernel.SECRET_NAME.test(segment.trim()));
	}
	
	/** whether a parsed bag holds a secret-named field at any depth; past SECRET_DEPTH a nested object is assumed to */
	static #holdsSecret(bag, depth = 0) {
		if (bag === null || typeof bag !== 'object') {
			return false;
		}
		if (depth > Kernel.SECRET_DEPTH) {
			return true;
		}
		
		return Object.entries(bag).some(([name, value]) => (Array.isArray(bag) === false && Kernel.secretName(name)) || Kernel.#holdsSecret(value, depth + 1));
	}
	
	/** whether a body rule's fragment may be shown: a form or a JSON document without a secret-named field, never a body read only raw */
	static #bodyShown(facts) {
		const form = facts.formFields();
		if (Object.keys(form).length > 0) {
			return Kernel.#holdsSecret(form) === false;
		}
		
		return facts.json !== null && typeof facts.json === 'object' && Kernel.#holdsSecret(facts.json) === false;
	}
	
	/** {method, uri, host, ua, ip} of a report — a key left out when the request has none */
	static #requestOf(facts) {
		// the raw uri, as the visitor sent it; the user agent capped at 512 chars
		const request = {method: facts.method, uri: facts.rawUri};
		// the site the visitor asked for: without it the sender names the machine the app runs on
		const host = facts.reportedHost();
		if (host !== '') {
			request.host = host;
		}
		const ua = fromBytes(facts.ua).slice(0, 512);
		if (ua !== '') {
			request.ua = ua;
		}
		if (facts.ip !== '') {
			request.ip = facts.ip;
		}
		
		return request;
	}
	
	/**
	 * the uncapped per-rule counter for this minute, of the verdict's rule and of every rule beside it; a listed address
	 * a person blocked is counted under its block's number too (Ruleset.THREAT_ID_MIN), with the same outcome
	 */
	count(verdict, now = Math.floor(Date.now() / 1000)) {
		if (verdict.isPass() || verdict.rule === null) {
			return;
		}
		try {
			const minute = Math.floor(now / 60);
			for (const one of [verdict, ...verdict.also]) {
				this.storeTier.hit(minute, one.rule.id, one.outcome);
				if (one.rule.kind === Ruleset.KIND_THREAT && one.rule.block !== undefined) {
					this.storeTier.hit(minute, one.rule.block, one.outcome);
				}
			}
		} catch {
			// counting is best-effort
		}
	}
	
	/**
	 * A minute's hits as rollup fields for codesafe-client's rollupExtra —
	 * `so:<id>` observed, `sb:<id>` blocked, and a vpatch's evidence:
	 * `se:<id>` reached, `sm:<id>` matched, `sa:<id>` matched signed in,
	 * `sp:<id>` spared (`sp:0` the heartbeat's twin), `su:<id>` held only on
	 * what was not read whole
	 */
	hits(minute) {
		const fields = {};
		for (const [id, counts] of Object.entries(this.storeTier.takeHits(minute))) {
			for (const [prefix, outcome] of Object.entries(Kernel.HIT_FIELDS)) {
				if (counts[outcome] > 0) {
					fields[prefix + id] = counts[outcome];
				}
			}
		}
		
		return fields;
	}
	
	/**
	 * A codesafe answer said the project's ruleset version (the ingest
	 * answers' `shield`): when the stored one is known and differs, the next
	 * pull is forced — no network here, the host's tick or schedule() pulls.
	 * True when it forced
	 */
	nudge(version) {
		try {
			const current = this.ruleset();
			if (Ruleset.isVersion(version) === false || current === null || current.version === '' || current.version === version) {
				return false;
			}
			this.storeTier.forcePull();
			
			return true;
		} catch {
			return false;
		}
	}
	
	/**
	 * The conditional GET: off under kill or without detect; skipped inside
	 * the interval unless forced — never while no usable ruleset is held
	 * since a pull failed: that one waits RETRY alone — and within RETRY of a
	 * pull that failed unless forced by the caller (`force`); locked while this process pulls
	 * already, or when the record's lock was held past the wait or taken over
	 * and the answer not stored (the next pull waits RETRY, as after a
	 * failure); fresh · unchanged (304, the ceiling renewed) · refused (an
	 * unknown contract, or the door's 401 for this key — stored unusable, so
	 * every rule lifts) · failed (the cache left alone, the next pull waits
	 * RETRY)
	 */
	async pull(consent, now = Math.floor(Date.now() / 1000), force = false) {
		if (consent.active() === false) {
			return Kernel.PULL_OFF;
		}
		try {
			// with the kernel's modules; a 304 writes the record back as it was stored
			const record = this.storeTier.read();
			let current = Ruleset.fromRecord(record, this.sealKey, this.platforms);
			// a record that is not this kernel's: the door is asked for the whole ruleset now (no If-None-Match), and a sealed
			// unusable record fetched now takes its place, so while the door is down RETRY and the lock apply as to no record at
			// all — one request a minute and one log line, not one per tick
			const refused = current === null && record !== null && typeof record === 'object';
			if (refused) {
				this.#log('stored ruleset refused (seal, contract or modules not this kernel\'s): pulling whole');
				const standIn = Ruleset.refused(now, this.platforms.map((platform) => platform.name()));
				current = standIn;
				// held elsewhere: the pull goes on, and its own write takes the stand-in's place
				this.#stored((latest, revision) => standIn.after(revision), null);
			}
			const failedAt = this.storeTier.pullFailedAt();
			// no usable ruleset since a pull failed (the stand-in for a refused record, fetched now): asked again after RETRY, as with no record
			// at all, never only after the interval
			const waiting = current !== null && current.usable === false && failedAt !== 0 && failedAt <= now;
			// a stored ruleset younger than the interval is enough, unless a pull was forced
			if (force === false && refused === false && current !== null && this.storeTier.pullForced() === false && current.fetchedAt + this.interval > now
				&& waiting === false) {
				return Kernel.PULL_SKIPPED;
			}
			// a pull that failed less than RETRY ago holds this one off, forced by a request or not; a failure that lies ahead (the
			// clock set back) holds nothing
			if (force === false && failedAt !== 0 && failedAt <= now && now < failedAt + Kernel.RETRY) {
				return Kernel.PULL_SKIPPED;
			}
			if (this.storeTier.lock() === false) {
				return Kernel.PULL_LOCKED;
			}
			let pulled;
			try {
				pulled = await this.#fetch(current, now);
			} finally {
				this.storeTier.unlock();
			}
			// a pull whose write the record's lock held off is asked again after RETRY too, never on the next request's tick
			this.storeTier.pullFailed(pulled === Kernel.PULL_FAILED || pulled === Kernel.PULL_LOCKED ? now : 0);
			
			return pulled;
		} catch (error) {
			this.#log('pull failed: ' + (error?.message ?? error));
			this.storeTier.pullFailed(now);
			
			return Kernel.PULL_FAILED;
		}
	}
	
	/** the pull on a timer — every `everyMs` (it skips inside its interval), unref()ed so it never holds the process open */
	schedule(consent, everyMs = 60000) {
		const tick = () => {
			try {
				// the host's consent function inside the try: one that throws must
				// not escape a timer callback, where nothing catches it but the process
				const decided = typeof consent === 'function' ? consent() : consent;
				this.pull(decided).catch(() => {
					// pulling is best-effort
				});
			} catch (error) {
				this.#log('consent failed: ' + (error?.message ?? error));
			}
		};
		if (this.#timer === null) {
			tick();
			this.#timer = setInterval(tick, everyMs);
			this.#timer.unref?.();
		}
		
		return this;
	}
	
	stop() {
		if (this.#timer !== null) {
			clearInterval(this.#timer);
			this.#timer = null;
		}
	}
	
	async #fetch(current, now) {
		// X-Console-Key: the name an instance older than the rename reads
		const headers = {'X-Codesafe-Key': this.key, 'X-Console-Key': this.key, 'Accept': 'application/json', [Kernel.HEADER_KINDS]: this.kinds(),
			[Kernel.HEADER_PLATFORMS]: [Kernel.PLATFORM_CORE, ...this.#platformWords()].join(',')};
		// what the last pull left out, so the door knows the site does not hold it
		if (current !== null && current.dropped.length > 0) {
			headers[Kernel.HEADER_DROPPED] = current.dropped.slice(0, Ruleset.DROPPED_MAX).join(',');
		}
		// the rules this host runs cut, so codesafe says so on each
		const cut = current === null ? [] : Kernel.cutRules(current.rules);
		if (cut.length > 0) {
			headers[Kernel.HEADER_CUT] = cut.slice(0, Ruleset.DROPPED_MAX).join(',');
		}
		// what the host's setup keeps from the kernel, so codesafe says so on the site
		if (this.#hostWords.size > 0) {
			headers[Kernel.HEADER_HOST] = [...this.#hostWords].join(',');
		}
		const server = Kernel.serverName();
		if (server !== '') {
			headers[Kernel.HEADER_SERVER] = server;
		}
		// conditional: the door answers 304 while the ruleset is the one this digest names
		if (current !== null && current.digest !== '') {
			headers['If-None-Match'] = `"${current.digest}"`;
		}
		const response = await (this.http ?? Kernel.transport)(this.url + Kernel.DOOR, headers, this.timeoutMs);
		const status = Number(response?.status ?? 0);
		// unchanged: the same rules, their fetched_at renewed (and the ceiling with it) — only a record that read back sealed, and sealed
		// again; never the stand-in for a refused record: no If-None-Match went out for it, so a 304 is no answer to this pull
		if (status === 304 && current !== null && current.isRefused() === false) {
			const renewed = current.withFetchedAt(now, Kernel.#header(response, Kernel.HEADER_VERSION));
			
			return this.#stored((latest, revision) => renewed.carrying(latest, now).after(revision), current) ? Kernel.PULL_UNCHANGED : Kernel.PULL_LOCKED;
		}
		// codesafe refusing this key (rotated, its project switched off or deleted) over the connection the site trusts, not a
		// site cut off: every rule lifts, as on a contract this kernel does not know, and the interval applies
		if (status === 401 && Kernel.#refusesKey(response)) {
			this.#log('pull answered 401: the door refuses this key, every rule lifted until it answers');
			const refused = Ruleset.refused(now, this.platforms.map((platform) => platform.name()));
			
			return this.#stored((latest, revision) => refused.after(revision), current) ? Kernel.PULL_REFUSED : Kernel.PULL_LOCKED;
		}
		if (status !== 200) {
			this.#log('pull answered ' + status);
			
			return Kernel.PULL_FAILED;
		}
		// far past what RULES_MAX, VPATCHES_MAX and THREATS_MAX hold: a larger answer is no door's, and is never decoded
		if (response?.truncated === true || String(response?.body ?? '').length > Kernel.BODY_MAX) {
			this.#log(`pull answered more than ${Kernel.BODY_MAX} bytes`);
			
			return Kernel.PULL_FAILED;
		}
		let payload;
		try {
			payload = Ruleset.decode(String(response?.body ?? ''));
		} catch {
			payload = null;
		}
		if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
			this.#log('pull answered no JSON');
			
			return Kernel.PULL_FAILED;
		}
		const ruleset = Ruleset.fromPayload(payload, now, Kernel.#header(response, 'X-Shield-Sha256'), Kernel.#header(response, Kernel.HEADER_VERSION),
			this.platforms);
		// stored even when unusable, so an unknown contract is not fetched again on every tick; with the step backs, offers and vouches of
		// the record before it that still hold: the same machine decision served again to block
		if (this.#stored((latest, revision) => ruleset.carrying(latest, now).after(revision), current) === false) {
			return Kernel.PULL_LOCKED;
		}
		if (ruleset.dropped.length > 0) {
			this.#log(`pull kept ${ruleset.rules.length} rules and left out rule ${ruleset.dropped.slice(0, Ruleset.DROPPED_MAX).join(', ')}: past the ${Ruleset.RULES_MAX} match and rate rules, `
				+ `the ${Ruleset.ADDRESS_RULES_MAX} rules on one address or the ${Ruleset.VPATCHES_MAX} vpatches a kernel keeps, or refused by its own checks`);
		}
		if (ruleset.usable === false) {
			this.#log(`pull refused: contract ${JSON.stringify(payload.contract ?? null)} dialect ${JSON.stringify(payload.dialect ?? null)}`);
			
			return Kernel.PULL_REFUSED;
		}
		
		return Kernel.PULL_FRESH;
	}
	
	/**
	 * A pull's record written under the record's lock (Store's hold()): `build(latest, revision)` makes it from the record
	 * every process shares as it stands now — a step back, an offer or a vouch written since `current` was read is in it,
	 * `current` where it does not read back — and the revision that record carries, which the write goes one past. False,
	 * nothing written, where another process holds the lock past the wait or took it over before the write (Store's
	 * holding()): the pull answers PULL_LOCKED and the next one waits RETRY — the PHP twin's stored()
	 */
	#stored(build, current) {
		if (this.storeTier.hold() === false) {
			this.#log('pull not stored: the record is locked');
			this.#kept(build, current);
			
			return false;
		}
		try {
			const [, shared, latest] = this.#sharedRecord();
			const record = build(latest ?? current, Ruleset.revisionOf(shared)).toRecord(this.sealKey);
			// a lock another process took over as stale is theirs: two holders never write at once
			if (this.storeTier.holding() === false) {
				this.#log('pull not stored: the record\'s lock was taken over');
				this.storeTier.keep(record);
				this.#rulesetRead = false;
				
				return false;
			}
			this.storeTier.write(record);
			// judge() reads the store again
			this.#rulesetRead = false;
			// this process judges by it; a restart reads the file's older record until the next pull
			if (this.storeTier.fileRefused()) {
				this.#log('pull kept in this process alone: the store\'s file did not take it');
			}
			
			return true;
		} finally {
			this.storeTier.release();
		}
	}
	
	/**
	 * A pull's record kept in this process's memory alone (Store's keep()), built as #stored() builds it from the record
	 * read without the lock, where another process holds the lock past the wait: the rules pulled judge here until a
	 * pull stores them, as after a failed file write, and the next pull past RETRY is owed (forcePull()). Never throws:
	 * the record as stored stands then
	 */
	#kept(build, current) {
		try {
			const [, shared, latest] = this.#sharedRecord();
			this.storeTier.keep(build(latest ?? current, Ruleset.revisionOf(shared)).toRecord(this.sealKey));
			// the write is still owed: the next pull past RETRY runs, however fresh the kept record
			this.storeTier.forcePull(true);
			this.#rulesetRead = false;
		} catch {
			// nothing kept
		}
	}
	
	/**
	 * What X-Shield-Platforms names beside the core: each module's name, then the words it reads beyond its first
	 * release (a module's optional words(): WordPress's XML-RPC), so a door serves a rule in those words only to a
	 * kernel that reads them
	 */
	#platformWords() {
		return this.platforms.flatMap((platform) => [platform.name(),
			...(typeof platform.words === 'function' ? platform.words() : []).filter((word) => typeof word === 'string' && word !== '')]);
	}
	
	/** one header of the transport's answer, any case; '' when absent */
	/**
	 * whether a 401 is the door's own refusal of the key — its JSON, `success` false — and no page a proxy or an HTTP login in
	 * front of the instance answers, which is a failed pull — the PHP twin's
	 */
	static #refusesKey(response) {
		const body = String(response?.body ?? '');
		// a door's refusal is a few bytes; anything longer is no door's, and is never decoded
		if (response?.truncated === true || body.length > Kernel.REFUSAL_MAX) {
			return false;
		}
		try {
			const payload = JSON.parse(body);
			
			return payload !== null && typeof payload === 'object' && Array.isArray(payload) === false && payload.success === false;
		} catch {
			return false;
		}
	}
	
	static #header(response, name) {
		for (const [key, value] of Object.entries(response?.headers ?? {})) {
			if (key.toLowerCase() === name.toLowerCase() && typeof value === 'string') {
				return value.trim();
			}
		}
		
		return '';
	}
	
	/**
	 * the default transport: fetch, a timeout on the whole exchange, no redirects; the body of a 200 and of a 401 (the
	 * door's refusal of the key, #refusesKey()) read as it streams in and no further than a byte past its cap — BODY_MAX,
	 * REFUSAL_MAX — so an answer past it says so (`truncated: true`, left out otherwise, as a host's own transport
	 * leaves it) without being held whole; never throws
	 */
	static async transport(url, headers, timeoutMs) {
		try {
			const response = await fetch(url, {
				headers: {...headers, 'User-Agent': Kernel.USER_AGENT},
				redirect: 'manual',
				signal: AbortSignal.timeout(timeoutMs),
			});
			const cap = {200: Kernel.BODY_MAX, 401: Kernel.REFUSAL_MAX}[response.status] ?? -1;
			let body = '';
			let truncated = false;
			if (cap === -1) {
				// an answer whose body this kernel never reads: let go unread
				await response.body?.cancel?.();
			} else {
				[body, truncated] = await Kernel.#readUpTo(response, cap);
			}
			
			return {status: response.status, headers: Object.fromEntries(response.headers.entries()), body, ...(truncated ? {truncated} : {})};
		} catch {
			return {status: 0, headers: {}, body: ''};
		}
	}
	
	/** a response's body as UTF-8 text, read until a byte past `cap` came in, and whether it ran past the cap */
	static async #readUpTo(response, cap) {
		// a fetch without web streams hands the text whole: past the cap it is dropped all the same
		if (typeof response.body?.getReader !== 'function') {
			const text = typeof response.text === 'function' ? await response.text() : '';
			
			return Buffer.byteLength(text) > cap ? ['', true] : [text, false];
		}
		const chunks = [];
		let length = 0;
		const reader = response.body.getReader();
		while (true) {
			const {done, value} = await reader.read();
			if (done) {
				break;
			}
			chunks.push(value);
			length += value.byteLength;
			if (length > cap) {
				await reader.cancel();
				
				return ['', true];
			}
		}
		
		return [new TextDecoder().decode(Buffer.concat(chunks)), false];
	}
	
	/**
	 * the threat section's word: the pseudo-rule (id THREAT_RULE, the section's mode) for a listed address not signed in
	 * and on no way to sign in (#signsIn()), with `block`, the number of a person's block of that address, where the
	 * section names one; null otherwise
	 */
	static #threatened(ruleset, facts) {
		const threats = ruleset.threats;
		// a caller the host cannot tell, with none it stands as, is not known to be signed in
		const caller = facts.known();
		const address = Ruleset.canonical(facts.ip);
		if (!threats || (caller.authed && caller.callerKnown) || threats.addresses?.[address] === undefined) {
			return null;
		}
		if (Kernel.signsIn(threats, facts)) {
			return null;
		}
		const block = threats.ids?.[address];
		
		return {id: Ruleset.THREAT_RULE, kind: Ruleset.KIND_THREAT, mode: String(threats.mode), ...(block === undefined ? {} : {block})};
	}
	
	/**
	 * Whether a project's own sign-in entry covers a path as sent, both as bytes: the entry is the path, or it is
	 * written `/folder/*` and the path lies below that folder in every reading a router or a Windows host has of it
	 * (Facts.routedPaths(): a `\` a slash there, a segment's trailing dots and blanks gone) and holds no `%` once
	 * decoded, which a server that decodes again would read anew. The folder itself is not below it, with its slash
	 * or without; `/*` names no folder and is read as a path — the PHP twin's covers()
	 */
	static covers(entry, sent) {
		// `/a/*` at least: a folder with a name
		if (entry.length < 4 || entry.endsWith('/*') === false) {
			return entry === sent;
		}
		const folder = entry.slice(0, -1);
		
		// the folder itself is read without its slash too, which lies outside it
		return sent.includes('%') === false && Facts.routedPaths(sent).every((path) => path.startsWith(folder));
	}
	
	/**
	 * Whether a request is on its way to sign in, which a listed address may still reach: the script it runs ends in a
	 * `pass` path, or a `pass_exact` entry covers its whole path (covers()), as the server maps it (path()) and as
	 * sent — an app's router
	 * reads the URI as sent, so //login and /a/../login reach another route — never with PATH_INFO behind the script, a raw `#` in
	 * the path, or a platform module routing it to a handler of its own (its optional routesElsewhere()); and for a `pass`
	 * naming a `.php`, the script the server says runs (Facts' serverScript()), where it says one, ends in it too. The
	 * server's word only takes a pass away — the PHP twin's signsIn(), public as it is
	 */
	static signsIn(threats, facts) {
		// the script that runs: /xmlrpc.php/wp-login.php is xmlrpc.php, its PATH_INFO no pass
		const path = facts.scriptPath();
		const whole = facts.path();
		// PATH_INFO behind a script passes nothing: nginx without fastcgi_split_path_info runs index.php for /wp-login.php/x, and an honest sign-in
		// carries none; nor does a raw `#`, which LiteSpeed reads as part of the path and nginx as its end
		if (path !== whole || facts.hashInPath()) {
			return false;
		}
		const ran = facts.serverScript();
		// the path as sent, decoded once with its dot segments and slash runs as they came: what an app's router routes
		const sent = facts.uri.split(/[?#]/)[0];
		// a sign-in script the site lacks runs index.php; a pass naming no script is a route, which the front controller runs; each
		// pass is text, read as its UTF-8 bytes as the path's are
		const passed = (threats.pass ?? []).map((pass) => toBytes(pass))
			.some((pass) => path.endsWith(pass) && (ran === '' || /\.php$/i.test(pass) === false || ran.endsWith(pass)))
			// a project's own sign-in route, the whole path: an app's router runs another action for /a/b/login or /login/x;
			// each entry is text, the path bytes, so it is read as its UTF-8 bytes as a condition's value is
			|| (sent === whole && (threats.pass_exact ?? []).some((one) => Kernel.covers(toBytes(one), sent)));
		
		// a module written before the member says it by its frame targets
		return passed && facts.platforms.some((platform) => (typeof platform.routesElsewhere === 'function' ? platform.routesElsewhere(facts) === true
			: Kernel.#framed(platform, facts))) === false;
	}
	
	/**
	 * Whether a request reaches a handler of a module's own by its frame targets (a module's targets(): each selects the
	 * handler a request reaches), any of them holding a value: how a module written before routesElsewhere() says it
	 * routes the request elsewhere — the PHP twin's framed()
	 */
	static #framed(platform, facts) {
		return platform.targets().some((target) => platform.values(String(target), facts).length > 0);
	}
	
	/**
	 * A rule's predicate over the request: `matched`, the fragment of the first of the field's subjects it matches, or
	 * null; `unread`, whether a subject that matched nothing was not read whole — the engine gave up, the subject was
	 * cut where the request's budget stopped (#regexFind()) or the body ran past RAW_CAP: observed, never "no match",
	 * so a payload past what is read is never passed unseen, and refused for its size only where REFUSE_UNREAD names
	 * every place that cut it, the UNREAD_* bits `cut` gives. A raw body's floor is its first BODY_CAP bytes (Facts'
	 * bodyRaw())
	 */
	#matched(rule, facts) {
		const subject = facts.field(rule.field);
		if (subject === null || subject === undefined) {
			return {matched: null, unread: false, cut: 0};
		}
		const literal = rule.op === 'equals' || rule.op === 'prefix' || rule.op === 'contains';
		// the URI decoded whole first, as PHP hands an app PATH_INFO, with its query as the app reads it, every `+` a space (a rule on
		// `union select` meets `union+select`); then the URI as read and its query so read — each where it differs, as the PHP
		// twin's subjects() and wholeSubjects()
		const whole = rule.field === 'uri' ? [...new Set([facts.wholeUri(), Facts.querySpaced(facts.wholeUri())])] : [subject];
		const subjects = rule.field === 'uri' ? [...new Set([...whole, subject, Facts.querySpaced(subject)])] : [subject];
		// the rule's value is text: a literal reads as its UTF-8 bytes, as the PHP twin's value is
		const bytesRule = {...rule, value: toBytes(rule.value)};
		// a raw body is read to BODY_CAP whatever the budgets left, a form's fields whole
		const floor = rule.field === 'body' && facts.bodyRaw() ? BODY_CAP : Infinity;
		let unread = false;
		let cut = 0;
		for (const one of subjects) {
			if (rule.op === 'regex') {
				// the rule's pattern, resolved once while the rule lives (#patternOf())
				const value = String(rule.value ?? '');
				const ci = rule.ci !== false;
				const resolved = Kernel.#patternOf(rule, value, ci);
				// a spelling beyond the URI decoded whole reads a long subject within a budget of its own
				const extra = whole.includes(one) === false;
				const found = Kernel.#regexFind(value, ci, one, false, facts, extra, floor, resolved);
				if (found.found !== null) {
					return {matched: found.found, unread: false, cut: 0};
				}
				unread ||= found.unread;
				// what left it unread (REFUSE_UNREAD): V8's throw, a pattern kept at the floor alone, else the floor's cut
				cut |= found.unread === false ? 0 : (found.error ? Kernel.UNREAD_GIVE_UP
					: (resolved.weighs.floor ? Kernel.UNREAD_FLOOR : Kernel.UNREAD_MATCH));
				continue;
			}
			// Facts hold bytes already; a ci literal (ci is on unless the rule says
			// false) reads the subject Facts folded once
			const found = Kernel.#matchBytes(bytesRule, one, literal && rule.ci !== false && one === subject ? facts.lowered(rule.field) : null);
			if (found !== null) {
				return {matched: found, unread: false, cut: 0};
			}
		}
		const capped = rule.field === 'body' && facts.bodyWasCapped();
		
		return {matched: null, unread: unread || capped, cut: cut | (capped ? Kernel.UNREAD_MATCH : 0)};
	}
	
	#rated(rule, facts, consent, now) {
		const {matched} = this.#matched(rule, facts);
		if (matched === null) {
			return null;
		}
		const key = Kernel.#rateKey(rule, facts);
		// no address, or nobody signed in: an ip- or user-keyed rule skips the request
		if (key === '') {
			return null;
		}
		const window = rule.rate.window;
		// every key counted apart; under memory pressure its network's fold counts a key new to the window past the network's first
		const count = this.storeTier.rate(rule.id, key, window, now, Kernel.rateFold(rule, facts), rule.rate.limit);
		if (count === null || count <= rule.rate.limit) {
			return null;
		}
		const blocks = Ruleset.blocks(rule.mode) && consent.blocks();
		
		// Retry-After: the seconds left in this window
		return new Verdict(blocks ? Verdict.BLOCK : Verdict.OBSERVE, rule, matched.slice(0, Kernel.MATCHED_MAX),
			'over limit', Math.ceil(count), window - (now % window));
	}
	
	/** the counter a request falls under; `route` is one counter for every request the rule matches */
	static #rateKey(rule, facts) {
		switch (rule.rate?.key) {
			case 'ip': return Kernel.rateAddress(facts.ip);
			case 'user': return facts.user;
			default: return '*';
		}
	}
	
	/**
	 * The address an ip-keyed rate rule counts: a v4 address as it is, a v6
	 * one as its /64 — the block one subscriber is handed, where every one of
	 * 2^64 addresses is free to use, so counting them one by one counts nothing
	 */
	static rateAddress(ip) {
		if (isIPv6(ip) === false) {
			return ip;
		}
		const bytes = Kernel.pack(ip);
		if (bytes === null) {
			return ip;
		}
		const words = [];
		for (let i = 0; i < 8; i += 2) {
			words.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
		}
		
		return words.join(':') + '::/64';
	}
	
	/**
	 * The network a rate key belongs to, byte for byte the PHP twin's: under memory pressure a key new to its window
	 * past the network's first Store.RATE_NETWORK_KEYS in the bucket is counted on the network's fold (Store's rate()).
	 * A name's is its sender's address (rateAddress()), so names rotated from one address share one count and stop
	 * taking memory while another sender's names are counted apart; an address's is its block (foldAddress()), so the
	 * /64s rotated inside one /48 do; '' for the route's one counter and a request without an address or block, which
	 * share it
	 */
	static rateFold(rule, facts) {
		const address = Kernel.rateAddress(facts.ip);
		switch (rule.rate?.key) {
			case 'user': return address;
			case 'ip': return Kernel.foldAddress(address);
			default: return '';
		}
	}
	
	/**
	 * The block an ip-keyed rate rule's key (rateAddress()) belongs to (rateFold()), byte for byte the PHP twin's: a v4
	 * address's /24, a v6 /64's /48; '' for any other key (a zone id kept whole)
	 */
	static foldAddress(address) {
		const v4 = /^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$/.exec(address);
		if (v4 !== null) {
			return `${v4[1]}.0/24`;
		}
		const v6 = /^([0-9a-f]{1,4}:[0-9a-f]{1,4}:[0-9a-f]{1,4}):[0-9a-f]{1,4}::\/64$/.exec(address);
		
		return v6 === null ? '' : `${v6[1]}::/48`;
	}
	
	/** #blockingFirst()'s order of each rules list, kept while the list lives */
	static #ordered = new WeakMap();
	/** #keyOf()'s key of each rule, kept while the rule lives */
	static #keys = new WeakMap();
	
	/**
	 * a ruleset's rules with those whose mode blocks first, each part in its own order: ordered once a list, as a
	 * ruleset's list never changes once built — a new revision, a step back or the rules past the ceiling are a new list
	 */
	static #blockingFirst(rules) {
		let ordered = Kernel.#ordered.get(rules);
		if (ordered === undefined) {
			// within each, a vpatch that walks a wildcard (a `*` target or decode path, an empty `[]`) after those that name
			// their values: its walk never spends what a named value is read with
			const rank = (rule) => (Ruleset.blocks(rule.mode) ? 0 : 2) + (Kernel.#walksWildcard(rule) ? 1 : 0);
			ordered = [0, 1, 2, 3].flatMap((each) => rules.filter((rule) => rank(rule) === each));
			Kernel.#ordered.set(rules, ordered);
		}
		
		return ordered;
	}
	
	/** whether a vpatch reads a wildcard: a target or a decode step naming `*`, or a bracket left empty (`a[]`) — the PHP twin's */
	static #walksWildcard(rule) {
		return (rule.conditions ?? []).some((entry) => (Object.hasOwn(entry ?? {}, GROUP_ANY) ? entry[GROUP_ANY] : [entry])
			.some((member) => [String(member?.target ?? ''), ...(member?.decode ?? []).map(String)]
				.some((name) => name.includes('*') || name.includes('[]') || name === TARGET_JSON_VALUES)));
	}
	
	/**
	 * A vpatch over the request: the value that passed (a parameter's, else
	 * the frame's) and whether all of it was answered — `who` and any nonce
	 * test — or null when it does not hold. A request that is not signed in
	 * lacks every capability; a signed-in one asks facts.can(). A condition
	 * over what the kernel did not read whole — a JSON body the host did not
	 * hand over, a decode step's values past DECODED_MAX or a module's own
	 * bound — is answered as holding once an entry that held answered pins
	 * the handler (#pins()), or a module's frame entry the kernel could not
	 * read does — an XML-RPC call past RAW_CAP is still xmlrpc.php's: the app
	 * reads it whole, and padding must not turn a block into an observe;
	 * `unread` says the answer rests on that. An entry that throws is unread
	 * and pins nothing, so a module's fault costs the rule judged, never the
	 * request. Where REFUSE_UNREAD names every place that left a condition
	 * unread (the UNREAD_* bits condition() gives as `cut`), it refuses
	 * wherever; what the kernel could not read of a JSON body it read itself
	 * refuses at the pinned handler only where it names UNREAD_OWN. A rule's
	 * answer is kept for the request: tally() reads what judge() read
	 *
	 * @returns {{matched: string, resolved: boolean, unread: boolean}|null}
	 */
	static patched(rule, facts) {
		const key = Kernel.#keyOf(rule);
		if (key === null) {
			return Kernel.#patchedNow(rule, Kernel.callerOf(rule, facts));
		}
		
		return facts.kept(`patched:${key}`, () => Kernel.#patchedNow(rule, Kernel.callerOf(rule, facts)));
	}
	
	/**
	 * a vpatch's key in what a request keeps: its id and what it reads, as a rule served again with other conditions is
	 * another rule; null without an id. Built once a rule: the kernel never changes a rule in place, a revision serves
	 * new ones
	 */
	static #keyOf(rule) {
		let key = Kernel.#keys.get(rule);
		if (key === undefined) {
			key = Number.isInteger(rule.id) ? `${rule.id}:${JSON.stringify([rule.who ?? '', rule.conditions ?? []])}` : null;
			Kernel.#keys.set(rule, key);
		}
		
		return key;
	}
	
	/**
	 * The request as the caller a vpatch is judged as. The caller the host tells (Facts' authed, can, nonce) where the
	 * request stands as no other (Facts' stood()) or the rule's code waits for the app to sign its caller in
	 * (behindSignIn()). Else the caller the request stands as where the host cannot tell one; else whichever of the two
	 * the rule is for, the told one first and an answer before none: the rule holds when it holds for either, since code
	 * outside a handler runs as the standing caller and the handler as the told one, and a request the told caller
	 * matched keeps that answer. Kept for the request, as patched() is: its tally and its report ask again — the PHP
	 * twin's
	 */
	static callerOf(rule, facts) {
		const stood = facts.stood();
		if (stood === facts) {
			return facts;
		}
		const key = Kernel.#keyOf(rule);
		
		return key === null ? Kernel.#callerNow(rule, facts, stood) : facts.kept(`caller:${key}`, () => Kernel.#callerNow(rule, facts, stood));
	}
	
	/** callerOf(), computed for a request that stands as another caller (`stood`) */
	static #callerNow(rule, facts, stood) {
		const who = String(rule.who ?? '');
		const told = facts.callerKnown ? Kernel.#whoAnswer(who, facts) : null;
		const standing = Kernel.#whoAnswer(who, stood);
		// two known callers the rule answers alike leave the told one, whatever the rule's code: no group is read for it
		if ((facts.callerKnown && told === standing) || Kernel.behindSignIn(rule, facts)) {
			return facts;
		}
		if (facts.callerKnown === false) {
			return stood;
		}
		if (told === true) {
			return facts;
		}
		if (standing === true) {
			return stood;
		}
		
		return standing === false && told === null ? stood : facts;
	}
	
	/**
	 * Whether a vpatch's code waits for the app to sign its caller in: a handler the app runs as the caller it settles,
	 * which a module names (a module's optional behindSignIn(): WordPress's REST and XML-RPC handlers). No module saying
	 * so is a no; one that throws answering is a yes: the caller the host tells, who waits where it cannot tell one
	 */
	static behindSignIn(rule, facts) {
		return facts.platforms.some((platform) => {
			try {
				return typeof platform.behindSignIn === 'function' && platform.behindSignIn(rule, facts) === true;
			} catch {
				return true;
			}
		});
	}
	
	/**
	 * What a vpatch's `who` answers for this caller: true for one it is for, false where the host cannot say (a caller it
	 * cannot tell, a capability it cannot answer), null for one it is not for
	 */
	static #whoAnswer(who, facts) {
		// whom the patch is for waits on the host: the match holds unanswered
		if (facts.callerKnown === false) {
			return who === WHO_ANYONE;
		}
		if (who === WHO_ANONYMOUS && facts.authed) {
			return null;
		}
		if (who.startsWith(WHO_LACKS) && facts.authed) {
			const can = facts.can(who.slice(WHO_LACKS.length));
			
			// the user has the capability: the patch is not for them; null: the host cannot say, so the match stays unanswered
			return can === true ? null : can === false;
		}
		
		return true;
	}
	
	/**
	 * Whether a vpatch names a handler whose method its app decides — a module's frame target (Ruleset.framed()), or the
	 * URL that reaches one as a module reads it (a module's optional namesHandler(): WordPress's REST route by a path
	 * under its prefix or a rest_route parameter). Its `method` then reads the methods the app runs the request as alone;
	 * a rule naming none patches code that runs with the method sent too, an init hook whatever the REST override says
	 * (values()). A module without the member, or one that throws, is taken to name one — the PHP twin's
	 */
	static namesHandler(rule, facts) {
		if (Ruleset.framed(rule, facts.platforms)) {
			return true;
		}
		
		return facts.platforms.some((platform) => {
			try {
				return typeof platform.namesHandler !== 'function' || platform.namesHandler(rule, facts) === true;
			} catch {
				return true;
			}
		});
	}
	
	/** patched(), computed */
	static #patchedNow(rule, facts) {
		// whether the rule names a handler whose method the app decides, which says what its method condition reads (values())
		const handled = Kernel.namesHandler(rule, facts);
		let resolved = Kernel.#whoAnswer(String(rule.who ?? ''), facts);
		if (resolved === null) {
			return null;
		}
		let matched = '';
		let framed = '';
		// whether an entry the kernel read pins the handler, and whether a condition it could not read whole waits on that
		let pinned = false;
		let unread = false;
		// the UNREAD_* bits the unread entries need to refuse where nothing pins the handler (REFUSE_UNREAD)
		let needs = 0;
		const entries = rule.conditions ?? [];
		// an upload's contents are read last, once every cheaper condition held
		for (const entry of [...entries.filter((entry) => Kernel.#readsUpload(entry) === false), ...entries.filter((entry) => Kernel.#readsUpload(entry))]) {
			let hit;
			try {
				hit = Kernel.held(entry, facts, handled);
			} catch {
				// a module or a test that throws costs this entry alone: unread, and it pins nothing
				hit = {matched: '', resolved: false, unread: true, frame: false, cut: Kernel.UNREAD_UNPINNED | Kernel.UNREAD_THROWN};
			}
			if (hit === null) {
				return null;
			}
			if (hit.unread === true) {
				unread = true;
				needs |= hit.cut ?? Kernel.UNREAD_UNPINNED;
			} else {
				resolved = resolved && hit.resolved;
			}
			// a module's frame it could not read still names the handler family (an XML-RPC call is xmlrpc.php's whatever it holds)
			pinned = pinned || ((hit.resolved || (hit.unread === true && hit.frame)) && Kernel.#pins(entry, facts.platforms));
			// a method, path or route value only stands in when no parameter's value matched
			if (hit.frame) {
				framed = framed === '' ? hit.matched : framed;
			} else if (matched === '') {
				matched = hit.matched;
			}
		}
		// what was not read refuses on the handler an entry pins, what the kernel read itself only where REFUSE_UNREAD says so,
		// and anywhere where REFUSE_UNREAD names every place that left it unread
		const pinnedRefuses = pinned && ((needs & Kernel.UNREAD_OWN) === 0 || (Kernel.REFUSE_UNREAD & Kernel.UNREAD_OWN) !== 0);
		const answered = unread === false || pinnedRefuses || (needs & ~Kernel.#refusing(facts)) === 0;
		
		return {matched: matched !== '' ? matched : framed, resolved: resolved && answered, unread};
	}
	
	/**
	 * Whether an entry pins the handler a request reaches: it selects
	 * (Ruleset.selects()) and none of its members reads the method, which
	 * every handler shares. A json: member pins only where the body was
	 * read, as patched() asks of an entry that held answered
	 */
	static #pins(entry, platforms) {
		if (Ruleset.selects(entry, platforms) === false) {
			return false;
		}
		
		return (Object.hasOwn(entry, GROUP_ANY) ? entry[GROUP_ANY] : [entry]).every((member) => member?.target !== 'method');
	}
	
	/** whether an entry reads an upload's contents — a plain condition: a group never holds one (Ruleset.entryWellFormed) */
	static #readsUpload(entry) {
		return String(entry?.target ?? '').startsWith('file-content:');
	}
	
	/**
	 * One entry: a plain condition, or a group — its first member that holds
	 * answered, else its first that holds unanswered (a body or a decode step
	 * the kernel could not read; no member waits on the host, a nonce test
	 * never being in one), a frame member's before any other, as an unread
	 * frame still names the handler — with `frame` saying whether the
	 * holding target is a frame target. `handled`: whether the entry's rule
	 * names a handler whose method the app decides (namesHandler())
	 *
	 * @returns {{matched: string, resolved: boolean, frame: boolean}|null}
	 */
	static held(entry, facts, handled = true) {
		const members = Object.hasOwn(entry, GROUP_ANY) ? entry[GROUP_ANY] : [entry];
		let pending = null;
		for (const member of members) {
			const hit = Kernel.condition(member, facts, handled);
			if (hit !== null) {
				hit.frame = Ruleset.isFrame(String(member.target ?? ''), facts.platforms);
				// an unread branch never answers for one that holds answered; of the unread, a frame names the handler (#patchedNow())
				if (hit.resolved) {
					return hit;
				}
				if (pending === null || (hit.frame && pending.frame === false)) {
					pending = hit;
				}
			}
		}
		
		return pending;
	}
	
	/**
	 * One condition: the value that passed it and whether it was answered, or
	 * null when none passes. Any value of a target with several is enough; an
	 * absent one never holds — but a nonce that is not there is an invalid
	 * one, and a present one needs the host, and an upload the host cannot
	 * read holds unanswered where no value passes; what the kernel did not
	 * read whole — a JSON body the host did not hand over, a query or a form
	 * that names the parameter past the pairs read and reads nothing of it, an upload past
	 * what FILE_BUDGET left or past what a regex reads of it, a decode step's
	 * values past DECODED_MAX or a module's own bound — holds the condition
	 * unanswered where no value read passes and says so (`unread`), for
	 * patched() to answer. One over the request's uploads is answered once,
	 * whichever rule asks it. `handled`: whether the condition's rule names a
	 * handler whose method the app decides (namesHandler())
	 */
	static condition(condition, facts, handled = true) {
		if (String(condition.target).startsWith('file-content:') === false) {
			return Kernel.#conditionNow(condition, facts, handled);
		}
		const names = facts.platforms.map((platform) => platform.name()).join(',');
		
		// read and paid for once: three vpatches asking it at one handler spend the upload budget once
		return facts.keptShared(`upload:${names}\0${JSON.stringify(condition)}`, () => Kernel.#conditionNow(condition, facts));
	}
	
	/** condition(), computed */
	static #conditionNow(given, facts, handled = true) {
		const target = String(given.target);
		// a host that routes a path without case reaches the handler a path condition names in any case
		const condition = target === 'path' && facts.caseless ? {...given, ci: true} : given;
		// what the kernel did not read — a JSON body past JSON_CAP, a module's target past its bounds, the decode steps' values
		// past the request's budget (DECODED_BUDGET) or a step's own bound — may hold what no value read did: the condition
		// holds unanswered and says so, for patched() to answer on the handler an entry pins; `cut`, the UNREAD_* bits it needs
		// to refuse where nothing pins it, UNREAD_OWN beside them over a JSON body the kernel read itself or a sub-request
		// built from one (Facts' jsonOwn)
		const own = (target.startsWith('json:') || facts.outer !== null) && facts.jsonOwn ? Kernel.UNREAD_OWN : 0;
		const cut = (bits) => ({matched: '', resolved: false, unread: true, cut: bits | own});
		// before exists and nonce_invalid: an unread body is neither absent nor missing its nonce
		if (target.startsWith('json:') && facts.jsonUnread) {
			return cut(Kernel.UNREAD_UNPINNED);
		}
		// a module's target over what the module did not read whole (WordPress's XML-RPC call past its bounds): the same
		const module = Ruleset.targetOf(target, facts.platforms);
		if (module !== null && typeof module.unread === 'function' && module.unread(target, facts) === true) {
			return cut(Kernel.UNREAD_UNPINNED);
		}
		// a query or a form that names the parameter past the pairs read may hold what no value read did: where none passes, unanswered; a
		// reader that threw is no cut the visitor's size made, and says so (UNREAD_THROWN)
		const held = Kernel.#INPUT_INITIALS.includes(target[0]) && Kernel.#cutInput(target, facts)
			? () => cut(Kernel.UNREAD_UNPINNED | (Kernel.#readsForm(target) && facts.formThrew ? Kernel.UNREAD_THROWN : 0))
			: Kernel.#unheld;
		const test = String(condition.test);
		const upload = target.startsWith('file-content:') ? target.slice('file-content:'.length) : null;
		if (upload !== null && test === 'exists') {
			// an upload is there whether or not it is read: its bytes are never needed
			return Kernel.#uploaded(facts, upload) ? {matched: '', resolved: true} : null;
		}
		// unreadable: an upload the host could not read — the host's failure, never a cap; fileCut: one past the upload budget;
		// over: a regex test's uploads past what its weight reads whose bytes it may hold on, read on below
		// the folder's index the server runs is no reading a `not_` test turns: GET / stays the home page to `not_in ["/"]`
		const over = upload !== null && test === 'regex' ? [] : null;
		const [values, unreadable, fileCut] = upload !== null
			? Kernel.contents(facts, upload, Kernel.#fileWeight(test, condition), Kernel.#holdsOn(test, condition), over)
			: [target === 'path' ? Kernel.#pathValues(facts, test.startsWith('not_') === false) : Kernel.values(target, facts, handled), false, false];
		// past the work count (WORK_BUDGET) this and every later condition hold unread, as a cut leaves them
		if (facts.spendWork(Kernel.#workOf(test, values, upload !== null, target, handled, facts)) === false) {
			return cut(Kernel.UNREAD_UNPINNED);
		}
		// a path reading beyond the URI decoded whole reads a long value within a regex budget of its own (spendRegex())
		const first = target === 'path' ? facts.cutPaths() : null;
		if (test === 'exists') {
			return values.length === 0 ? held() : {matched: values[0], resolved: true};
		}
		if (test === 'nonce_invalid') {
			// no nonce sent is an invalid one, unless the query or the form may hold it past the pairs read, or the upload it would be in was cut
			if (values.length === 0) {
				return held() ?? (fileCut ? cut(Kernel.UNREAD_UPLOAD) : {matched: '', resolved: true});
			}
			let resolved = true;
			for (const value of values) {
				const valid = facts.nonceValid(String(condition.value), fromBytes(value));
				if (valid === true) {
					return null;
				}
				resolved = resolved && valid === false;
			}
			
			return {matched: values[0], resolved};
		}
		const steps = condition.decode ?? [];
		// an upload past what FILE_BUDGET left may hold what no value read did; the UNREAD_* bits of what left it unread
		let short = fileCut ? Kernel.UNREAD_UPLOAD : 0;
		if (test === 'unsafe_html') {
			// the first value the filter changes; a value it cannot judge keeps the match unanswered
			let pending = null;
			for (const value of values) {
				const [decodedValues, partly] = steps.length === 0 ? [[value], false] : Kernel.#decodedOnce(value, steps, facts);
				short |= partly ? Kernel.UNREAD_UNPINNED : 0;
				// with the budget spent no value after a cut one is judged: the condition ends as its walk would
				if (partly && facts.remaining() === 0) {
					return cut(short);
				}
				for (const decoded of decodedValues) {
					// the host's filter costs a decoded value the budget its weight: what a step built is the request's to bound
					if (steps.length > 0 && facts.spend(HOST_TEST_WEIGHT) === false) {
						return cut(short | Kernel.UNREAD_UNPINNED);
					}
					const unsafe = facts.htmlUnsafe(fromBytes(decoded));
					if (unsafe === true) {
						return {matched: decoded, resolved: true};
					}
					pending ??= unsafe === null ? decoded : null;
				}
			}
			// what a step left unread, or an upload past the budget, may hold
			if (short !== 0) {
				return cut(short);
			}
			
			// an upload the host could not read is a value the filter could not judge
			return pending === null && unreadable === false ? held() : {matched: pending ?? '', resolved: false};
		}
		const regex = test === 'regex' || test === 'not_regex';
		for (const value of values) {
			const [decodedValues, partly] = steps.length === 0 ? [[value], false] : Kernel.#decodedOnce(value, steps, facts);
			short |= partly ? Kernel.UNREAD_UNPINNED : 0;
			// with the budget spent no value after a cut one is tested (spend()) and the rest add no bit the cut lacks:
			// it ends as its walk would, and a later rule with these steps reads one value, not all — the PHP twin's
			if (partly && facts.remaining() === 0) {
				return cut(short);
			}
			// a literal test reads the values a step built at once: the first that passes, false for none, null to read them one by one
			const at = steps.length === 0 || regex ? null : Kernel.#joinedRead(test, decodedValues, condition, facts);
			if (at !== null) {
				if (at !== false) {
					return {matched: decodedValues[at], resolved: true};
				}
				continue;
			}
			for (const decoded of decodedValues) {
				// a decoded value tested costs the budget one: what a step built is the request's to bound
				if (steps.length > 0 && facts.spend() === false) {
					return cut(short | Kernel.UNREAD_UNPINNED);
				}
				// an upload's regex runs over all of it, which its weight keeps short; any other value's past REGEX_SUBJECT_CAP may go unread
				const answer = regex
					? Kernel.#regexAnswer(test, decoded, condition, upload !== null, facts, first !== null && first.includes(value) === false)
					: {passed: Kernel.#passesOnce(test, decoded, condition, facts), cut: 0};
				if (answer.passed === true) {
					return {matched: decoded, resolved: true};
				}
				// a pattern the engine gave up on, or a test the host could not answer, answered neither yes nor no
				short |= regex ? answer.cut : (answer.passed === null ? Kernel.UNREAD_UNPINNED : 0);
			}
		}
		// an upload past what its weight reads is read as a long value is, from a pool of its own (facts.readUpload()), once a
		// request under one pattern, kept by its path: V8 hashes a string past 16 KiB by its length alone, so a map keyed by
		// the bytes would compare uploads alike but for their end whole. What that pool cannot read, or the engine throws
		// on, stays cut — the PHP twin's
		for (const [uploaded, bytes] of over ?? []) {
			const found = facts.keptShared(`readUpload:${condition.ci !== false ? 'i' : 'c'}:${uploaded.length}:${uploaded}:${condition.value}`,
				() => facts.readUpload(() => Kernel.#regexRead(String(condition.value), condition.ci !== false, bytes, false, facts, false, REGEX_SUBJECT_CAP)));
			if (found.unread) {
				short |= Kernel.UNREAD_UPLOAD;
			} else if (found.found !== null) {
				return {matched: bytes, resolved: true};
			}
		}
		// what a step left unread, an upload past the budget or a value past a pattern's reach may hold
		if (short !== 0) {
			return cut(short);
		}
		
		// an upload the host could not read may hold what no value read did
		return unreadable ? {matched: '', resolved: false} : held();
	}
	
	/** what the targets a query or a form answers begin with (query, body, request, method): no other is asked #cutInput() */
	static #INPUT_INITIALS = 'qbrm';
	
	/** a condition no cut input holds unanswered (#conditionNow()) */
	static #unheld = () => null;
	
	/** the targets read off the form's fields, and off the query's parameters */
	static #FORM_TARGET = /^(?:body|body-keys|request):/;
	static #QUERY_TARGET = /^(?:query|query-keys|request):/;
	
	/** whether a target reads the form's fields — the PHP twin's readsForm() */
	static #readsForm(target) {
		return Kernel.#FORM_TARGET.test(target);
	}
	
	/** whether a target reads the query's parameters */
	static #readsQuery(target) {
		return Kernel.#QUERY_TARGET.test(target);
	}
	
	/**
	 * Whether a target is read off a query or a form that has it past the pairs read (Facts' queryCut, formUnread,
	 * #past()): its parameter; and the method, which an app may take from a query parameter (a module's appMethod())
	 * — never a sub-request's, whose method its item names. A module's own target is the module's to hold unread (its
	 * unread(), its subRequests()): none is a query's or a form's. A sub-request's handler reads its batch's query and
	 * form too (values())
	 */
	static #cutInput(target, facts) {
		if (target === 'method') {
			// a cut that left no pair unread (a module's `complete`) holds no parameter the app could take its method from
			return facts.outer === null && facts.queryCut !== false && facts.queryCut.complete !== true;
		}
		const cut = (Kernel.#readsQuery(target) && Kernel.#past(facts.queryCut, target))
			|| (Kernel.#readsForm(target) && Kernel.#past(facts.formUnread, target));
		
		return cut || (facts.outer !== null && Kernel.#cutInput(target, facts.outer));
	}
	
	/**
	 * Whether a cut (Facts' queryCut, formUnread) may hold a value of the parameter a target names that nothing read:
	 * the cut says nothing of what lies past it, or the parameter's top-level key is one the cut names and reads
	 * nothing of (kept()) — read as a bag's is, so a `*` takes every key it begins and a target that names no parameter
	 * (`body-keys:`) every key, and the name before a dot too, which a parser may nest
	 */
	static #past(cut, target) {
		if (cut === true || cut === false) {
			return cut;
		}
		
		return Kernel.#topKeys(target.slice(target.indexOf(':') + 1)).some((name) => Kernel.kept(cut, name) === null);
	}
	
	/** the top-level keys a parameter's name may lie under: its own, and the name before a dot, which a parser may nest */
	static #topKeys(name) {
		const key = Kernel.segments(name)[0] ?? '';
		
		return [...new Set([key, key.split('.')[0]])];
	}
	
	/**
	 * Whether a cut names a parameter's top-level key: a module's unread pairs answer for themselves (names()), kept
	 * as sent and searched when asked; an object keyed by the parameters is read as a bag is (pick())
	 */
	static named(cut, name) {
		return typeof cut?.names === 'function' ? cut.names(name) === true : Kernel.pick(cut, name).length > 0;
	}
	
	/**
	 * What a cut reads of a parameter's top-level key: the fields a site may hold of the pairs kept that name it (a
	 * module's fields(): each a bag, read as the fields read are), none where no pair kept names it; null where the
	 * cut names it and reads nothing of it — a cut that only names, a pair past the bytes a module decodes
	 *
	 * @returns {object[]|null}
	 */
	static kept(cut, name) {
		if (typeof cut?.fields === 'function') {
			const bags = cut.fields(name);
			
			return Array.isArray(bags) ? bags.filter((bag) => bag !== null && typeof bag === 'object') : null;
		}
		
		return Kernel.named(cut, name) ? null : [];
	}
	
	/**
	 * A bag's values at a name (`read`: pick(), keys()) and, behind them, those of what the bag's cut kept of the
	 * name's key (kept()): every value a site that reads more pairs may hand its handler, each once
	 */
	static #withKept(read, bag, cut, name) {
		const values = read(bag, name);
		if (cut === true || cut === false) {
			return values;
		}
		let more = false;
		for (const key of Kernel.#topKeys(name)) {
			for (const fields of Kernel.kept(cut, key) ?? []) {
				for (const value of read(fields, name)) {
					values.push(value);
				}
				more = true;
			}
		}
		
		return more ? [...new Set(values)] : values;
	}
	
	/**
	 * what a condition handed its values costs the work count (WORK_BUDGET): one, and each value one more; a test other
	 * than a regex's or `exists` one more for every WORK_BYTES of a value it reads. A regex's bytes are the regex
	 * budgets'. An upload's condition costs one: its bytes are the upload budgets', and which of its files a test's
	 * weight hands it differs between PHP and Node. The bytes of WORK_KEPT_MIN values or more are summed once a
	 * request for the values the target names, whichever rule reads them, and charged to each; fewer are summed
	 * where they are asked — the PHP twin's Kernel::workOf()
	 */
	static #workOf(test, values, upload, target, handled, facts) {
		if (upload) {
			return 1;
		}
		const work = 1 + values.length;
		if (test === 'regex' || test === 'not_regex' || test === 'exists') {
			return work;
		}
		if (values.length < WORK_KEPT_MIN) {
			return work + Kernel.#workBytes(values);
		}
		// kept under the target and what its values hang on: a path test's `not_`, the handled flag a method reads
		const read = `work:${target}\0${test.startsWith('not_')}\0${handled}`;
		
		return work + facts.kept(read, () => Kernel.#workBytes(values));
	}
	
	/** the work count's bytes of a list of values (#workOf()): one for every WORK_BYTES of each */
	static #workBytes(values) {
		let bytes = 0;
		for (const value of values) {
			bytes += Math.ceil(value.length / WORK_BYTES);
		}
		
		return bytes;
	}
	
	/**
	 * A target's values over the request, as byte strings; over a sub-request (a batch's) its own, then its batch's:
	 * the handler reads the superglobals too, which stay the batch's — never the batch's JSON, which is the batch
	 * itself, and an upload's bytes contents() reads both of. A module's target is the module's to read, and none for
	 * a target no module given names. The path's are every reading a server may run (paths()) with its script, the
	 * folder's index the server says runs for a folder (#ranScript()), then the path decoded whole as an app reads it
	 * (wholePaths()). The method's are the methods the app may run the request as (appMethods()) and, for a rule that
	 * names no handler whose method the app decides (`handled` false: namesHandler()), the method sent too; GET beside a
	 * HEAD, whose GET handler the app runs (Express, Laravel, Symfony, WordPress's REST server, a plain script) — the PHP
	 * twin's values()
	 */
	static values(target, facts, handled = true) {
		if (target === 'method') {
			// the methods the app may run the request as: WordPress's REST override, where a module reads one, and the method sent where either may run;
			// code outside such a handler (an init hook) runs before the override is read, with the method sent
			const methods = handled ? facts.appMethods() : [...new Set([...facts.appMethods(), facts.method.toUpperCase()])];
			
			// a HEAD request runs the GET handler where the app has no HEAD one, so a rule naming GET reaches it; at a dispatch the module
			// names the methods the handler runs as
			return methods.includes('HEAD') && facts.platforms.some((platform) => typeof platform.decidesMethods === 'function'
				&& platform.decidesMethods(facts) === true) === false ? [...new Set([...methods, 'GET'])] : methods;
		}
		if (target === 'path') {
			return Kernel.#pathValues(facts, true);
		}
		if (target === TARGET_JSON_VALUES) {
			// walked once a request, whichever rules name it; a copy, as the caller may change it
			return [...facts.kept('jsonValues', () => Kernel.jsonValues(facts))];
		}
		const platform = Ruleset.targetOf(target, facts.platforms);
		if (platform !== null) {
			// read once per request: WordPress's routes are read off every spelling of the URI, for each rule that names one; a copy, as the caller may change it
			return [...facts.kept(`values:${platform.name()}\0${target}`, () => platform.values(target, facts))];
		}
		const prefix = target.includes(':') ? target.slice(0, target.indexOf(':')) : target;
		// read once per request, a copy as above: judging and the count then hand the decode cache the same strings, whose
		// hash each string keeps, where a value read again is a new string hashed again
		const values = prefix === 'file-content' ? Kernel.#own(target, facts) : [...facts.kept(`own:${target}`, () => Kernel.#own(target, facts))];
		if (facts.outer === null || prefix === 'json' || prefix === 'file-content') {
			return values;
		}
		
		return [...values, ...Kernel.values(target, facts.outer)];
	}
	
	/**
	 * The path target's values (values()): every reading a server may run (paths()) with its script, then the path
	 * decoded whole as an app reads it (wholePaths()). For a test that is no `not_` one (`server`) also the folder's
	 * index the server says runs (#ranScript()) and each reading as a router or a Windows host runs it
	 * (Facts.routedPaths()): none of those turns a `not_` test, so `/x/` stays `/x/` to `not_suffix /`, while the
	 * request's own readings still turn it; and where a reading holds a Windows short name (`WP-CON~1`) the script the
	 * server says runs (Facts' serverScript(), by its long names where the adapter hands one) — the PHP twin's
	 * pathValues()
	 */
	static #pathValues(facts, server) {
		// read once per request: each path condition of each rule asks again; a copy, as the caller may change it
		return [...facts.kept(server ? 'pathValues:server' : 'pathValues', () => {
			// a script reached with PATH_INFO behind it is that script too; every reading a server may run counts, path() first, each
			// as a router or a Windows host runs it too (routedPaths())
			const paths = facts.paths().flatMap((path) => (server ? Facts.routedPaths(path) : [path])).flatMap((path) => [path, Facts.scriptOf(path)]);
			const ran = server ? Kernel.#ranScript(facts) : '';
			// a Windows host runs /wp-content/x.php for /WP-CON~1/x.php: the script the server names, by its long names
			const long = server && facts.paths().some((path) => SHORT_NAME.test(path)) ? facts.serverScript() : '';
			
			// a payload in the path is read in the spelling PHP hands the app too
			return [...new Set([...paths, ...(ran === '' ? [] : [ran]), ...(long === '' ? [] : [long]), ...facts.wholePaths()])];
		})];
	}
	
	/**
	 * The script the server says runs (serverScript(), which no Node adapter sets) where no reading of the path names
	 * it, else '': a folder's own index, where a reading is the script's folder, or ends in it behind a prefix the server
	 * strips (a multisite's /site2); and a script the server found by its name without the `.php`, where a reading is
	 * that name or lies below it (Apache's MultiViews). A reading below the folder is a route its front controller runs,
	 * as is a `.php` the site lacks — the PHP twin's ranScript()
	 */
	static #ranScript(facts) {
		const ran = facts.serverScript();
		// the folder the script sits in, with its trailing slash
		const folder = ran.slice(0, ran.lastIndexOf('/') + 1);
		// the script without its `.php`: the PHP twin's serverScriptOf() names none without one
		const name = ran.slice(0, -'.php'.length);
		
		return ran !== '' && facts.paths().some((path) => path === folder || (path.endsWith(folder) && path.startsWith(folder) === false)
			|| path === name || path.startsWith(`${name}/`)) ? ran : '';
	}
	
	/**
	 * A request: target's own values: the query's and the form's, then what the host's request bag (Facts' request)
	 * holds beside them — PHP's $_REQUEST takes the cookies in where request_order leaves them in. A union, never the
	 * bag alone, as in the PHP twin
	 */
	static #requested(facts, name) {
		const sent = [...Kernel.#withKept(Kernel.pick, facts.query, facts.queryCut, name), ...Kernel.#withKept(Kernel.pick, facts.formFields(), facts.formUnread, name)];
		
		return facts.request === null ? sent : [...sent, ...Kernel.pick(facts.request, name).filter((value) => sent.includes(value) === false)];
	}
	
	/** a parameter target's values over the request's own bags */
	static #own(target, facts) {
		const at = target.indexOf(':');
		const prefix = at === -1 ? target : target.slice(0, at);
		const name = at === -1 ? '' : target.slice(at + 1);
		switch (prefix) {
			case 'query': return Kernel.#withKept(Kernel.pick, facts.query, facts.queryCut, name);
			case 'body': return Kernel.#withKept(Kernel.pick, facts.formFields(), facts.formUnread, name);
			case 'request': return Kernel.#requested(facts, name);
			case 'json': return Kernel.#jsonPicked(facts, name);
			case 'cookie': return Kernel.pick(facts.cookies, name);
			case 'header': {
				// a header the request carries, never a member every object has (`constructor`); the name folded as PHP's strtolower() folds it
				const key = asciiLower(name);
				const header = Object.hasOwn(facts.headers, key) ? facts.headers[key] : undefined;
				
				return header === undefined || header === null ? [] : (Array.isArray(header) ? header : [header]).map((value) => Facts.bytes(value));
			}
			case 'file': return Kernel.pick(facts.files, name);
			case 'file-content': return Kernel.contents(facts, name)[0];
			case 'query-keys': return Kernel.#withKept(Kernel.keys, facts.query, facts.queryCut, name);
			case 'body-keys': return Kernel.#withKept(Kernel.keys, facts.formFields(), facts.formUnread, name);
			default: return [];
		}
	}
	
	/**
	 * A regex or not_regex test over a subject as a condition reads it (#regexFind()): `passed` true or false, null where
	 * it is not known, which leaves the condition unread, and `cut` the UNREAD_* bit of what left it so (REFUSE_UNREAD):
	 * V8's throw, a pattern kept at the floor alone, else the floor's cut. An upload's whole (`whole`) is read within its
	 * weight, a path reading beyond the URI decoded whole (`extra`) within a budget of its own
	 *
	 * @returns {{passed: boolean|null, cut: number}}
	 */
	static #regexAnswer(test, subject, condition, whole, facts, extra = false) {
		const value = String(condition.value ?? '');
		const ci = condition.ci !== false;
		// the condition's pattern, resolved once while the condition lives (#patternOf())
		const resolved = Kernel.#patternOf(condition, value, ci);
		const {found, unread, error} = Kernel.#regexFind(value, ci, subject, whole, facts, extra, Infinity, resolved);
		if (unread) {
			return {passed: null, cut: error ? Kernel.UNREAD_GIVE_UP
				: (resolved.weighs.floor ? Kernel.UNREAD_FLOOR : Kernel.UNREAD_UNPINNED)};
		}
		
		return {passed: test === 'regex' ? found !== null : found === null, cut: 0};
	}
	
	/**
	 * what a test over an upload's bytes weighs (FILE_WEIGHTS): a regex without a quantifier as a literal test does, as
	 * V8 runs it in a line; any other regex by what one start of it costs
	 */
	static #fileWeight(test, condition) {
		if (test === 'regex' || test === 'not_regex') {
			const value = String(condition.value ?? '');
			const ci = condition.ci !== false;
			
			return Kernel.#linear(value, ci) ? 1 : Kernel.#weighted(FILE_WEIGHTS[test], value, ci);
		}
		
		return Object.hasOwn(FILE_WEIGHTS, test) ? FILE_WEIGHTS[test] : 1;
	}
	
	/**
	 * An upload field's contents (facts.fileContent()) as a test of this
	 * weight reads them within FILE_BUDGET, each costing its size times the
	 * weight, FILE_TEST_MIN at least; whether the host could not read one;
	 * and whether one was past what the budget left — unless `holds`, read
	 * over it once as a literal test costs, finds nothing the test could
	 * hold on (#scanned()). Where `over` is given, an upload whose bytes that
	 * read found the test could hold on is added to it with its path instead
	 * of cut, for the value machinery to read from a pool of its own
	 * (facts.readUpload()). A failed upload, with no path, never reached the
	 * app and is not there. A batch's sub-request has none of its own: its
	 * handler reads its batch's, through the batch's own reads
	 *
	 * @returns {[string[], boolean, boolean]}
	 */
	static contents(facts, name, weight = 1, holds = null, over = null) {
		const contents = [];
		let unread = false;
		let cut = false;
		for (const path of Kernel.pick(facts.uploads, name)) {
			if (path === '') {
				continue;
			}
			// past what the budget left for the least test: not even opened
			if (FILE_TEST_MIN > facts.fileRemaining(fromBytes(path))) {
				cut = true;
				continue;
			}
			// the path as the host gave it, not as the bytes a rule reads; asked for no more than this test may still read
			const content = facts.fileContent(fromBytes(path), Math.floor(facts.fileRemaining(fromBytes(path)) / weight));
			unread = unread || content === null;
			// checked before it is spent: an upload cut leaves the budget to a smaller one after it
			if (typeof content === 'string' && facts.spendFile(Math.max(content.length * weight, FILE_TEST_MIN), fromBytes(path))) {
				contents.push(content);
			} else if (content !== null) {
				// past what its weight reads: cut, unless its bytes tell the test cannot hold on it, or they are read on (`over`)
				const named = fromBytes(path);
				const whole = Kernel.#scanned(facts, named, content, holds, over === null);
				if (over !== null && typeof whole === 'string') {
					over.push([named, whole]);
				} else if (whole !== false) {
					cut = true;
				}
			}
		}
		if (facts.outer === null) {
			return [contents, unread, cut];
		}
		// read once per request, however many sub-requests reach the rule
		const [outers, outerUnread, outerCut] = Kernel.contents(facts.outer, name, weight, holds, over);
		
		return [[...contents, ...outers], unread || outerUnread, cut || outerCut];
	}
	
	/**
	 * An upload past what its test's weight reads, read whole within what the budget left and charged as a literal test
	 * reads it: false where it holds nothing the test could hold on (`holds` false) — it has no match then; its bytes
	 * where it may; null where they were not read — a test that cannot tell from the bytes (`holds` null), an upload past
	 * what the budget left — and it stays cut. Where its bytes are not read on (`cutOnly`), its head is read first
	 * (facts.fileHead(), FILE_TEST_MIN bytes, charged as the least test): one the test could hold on keeps it cut, the
	 * rest never read — the PHP twin's scanned()
	 */
	static #scanned(facts, path, content, holds, cutOnly = false) {
		if (holds === null) {
			return null;
		}
		if (cutOnly && typeof content === 'number') {
			const head = facts.fileHead(path, FILE_TEST_MIN);
			// a head shorter than asked is all of the upload: read whole below, as one no reader read a head of
			if (typeof head === 'string' && head.length === FILE_TEST_MIN && holds(head)) {
				facts.spendFile(FILE_TEST_MIN, path);
				
				return null;
			}
		}
		// the length a heavier test was refused: asked again for all the budget left
		const whole = typeof content === 'number' ? facts.fileContent(path, facts.fileRemaining(path)) : content;
		if (typeof whole !== 'string' || facts.spendFile(Math.max(whole.length, FILE_TEST_MIN), path) === false) {
			return null;
		}
		
		return holds(whole) ? whole : false;
	}
	
	/**
	 * What tells from an upload's bytes whether a test could hold on it (#scanned()): `has_markup` needs one of `<`,
	 * `=`, `:` or `&` (a character reference decodes to the others), a regex a byte of every set it needs
	 * (RegexGate.needs()) and one of its runs whole (RegexGate.literals()); null where the bytes cannot tell — any other
	 * test, a not_regex, a condition that decodes the upload first — the PHP twin's holdsOn()
	 */
	static #holdsOn(test, condition) {
		if ((condition.decode ?? []).length > 0 || (test === 'regex' && typeof condition.value !== 'string')) {
			return null;
		}
		if (test === 'has_markup') {
			return (bytes) => /[<=:&]/.test(bytes);
		}
		if (test !== 'regex') {
			return null;
		}
		const weighs = Kernel.#weighs(condition.value, condition.ci !== false);
		
		return (bytes) => (weighs.needs.length === 0 || Kernel.#lacks(bytes, weighs.needs).lacks === false)
			&& (weighs.literals.length === 0 || Kernel.#lacksLiterals(bytes, weighs.literals).lacks === false);
	}
	
	/** whether an upload field holds an upload with a path, its own or the batch's a sub-request came in */
	static #uploaded(facts, name) {
		return Kernel.pick(facts.uploads, name).some((path) => path !== '') || (facts.outer !== null && Kernel.#uploaded(facts.outer, name));
	}
	
	/**
	 * A bag's values at a name: `a[b][c]` walks nested objects, a segment
	 * ending in `*` (or empty, `a[]`) takes every key with that prefix; an
	 * object reached gives every leaf (the bags hold text: a key or value is
	 * UTF-8 encoded). The name is read in every shape a framework holds it
	 * in (#reached()) — the PHP twin's pick()
	 */
	static pick(bag, name) {
		const values = [];
		for (const node of Kernel.#reached(bag, name)) {
			Kernel.#leaves(node, values);
		}
		
		return values;
	}
	
	/**
	 * The nodes a name reaches in a bag, in each shape a parser holds it in: nested (qs, PHP); `a[b]` as its own key
	 * (Node's querystring, Express 5's default query parser, body-parser's urlencoded with extended:false, `a[]` too);
	 * the brackets past qs's depth kept as one key (`a[b][c][d][e][f][g]` is f's `[g]`); `a.b` nested as qs's allowDots
	 * nests it, beside its own key. A name with a wildcard or a list in the brackets a parser kept whole takes each
	 * own key spelled so (#flatKeys(): `a[b*]` takes `a[bc]`, `a[]` takes `a[0]`). qs's other shapes the nested walk
	 * reads already: `a[0]` an array's index or an object's key past arrayLimit, a name sent twice an array of both
	 * values — the PHP twin's reached()
	 */
	static #reached(bag, name) {
		const segments = Kernel.segments(name);
		const nodes = Kernel.#walk([bag], segments);
		if (name.includes('[')) {
			for (let at = 0; at < segments.length; at++) {
				const rest = segments.slice(at);
				const wild = rest.some((segment) => segment === '' || segment.endsWith('*'));
				const key = at === 0 ? name : `[${rest.join('][')}]`;
				for (const node of Kernel.#walk([bag], segments.slice(0, at))) {
					if (node === null || typeof node !== 'object') {
						continue;
					}
					if (wild) {
						// the brackets kept whole past the walk have no name before them
						for (const [flat] of Kernel.#flatKeys(node, at === 0 ? rest : ['', ...rest])) {
							nodes.push(node[flat]);
						}
					} else if (Object.hasOwn(node, key)) {
						nodes.push(node[key]);
					}
				}
			}
		} else if (name.includes('.') && name.split('.').includes('') === false) {
			nodes.push(...Kernel.#walk([bag], name.split('.')));
		}
		
		return nodes;
	}
	
	/**
	 * The keys of the objects at a name ('' = the bag's own) — a key is input too; beside them, for a name, the keys
	 * under it a parser kept whole in the bag (`a[k]…` for `a`, #flatKeys()): the segment right after the name's, each
	 * once — the PHP twin's keys()
	 */
	static keys(bag, name) {
		const keys = [];
		const segments = Kernel.segments(name);
		for (const node of Kernel.#walk([bag], segments)) {
			if (node !== null && typeof node === 'object') {
				for (const key of Object.keys(node)) {
					keys.push(toBytes(key));
				}
			}
		}
		if (segments.length > 0 && bag !== null && typeof bag === 'object') {
			const under = Kernel.#flatKeys(bag, segments, true).map(([, parts]) => parts[segments.length]);
			for (const key of new Set(under)) {
				keys.push(toBytes(key));
			}
		}
		
		return keys;
	}
	
	/**
	 * The own keys of `node` a parser kept whole — `a[b]…`, or `[g]…` past qs's depth — whose segments read as
	 * `pattern` reads keys (#readsKeys()), each with its segments: as many segments as the pattern's, or with `more` at
	 * least one past them (keys()). A key with anything outside its brackets (`a[b]c`) is another name — the PHP twin's
	 * flatKeys()
	 *
	 * @returns {[string, string[]][]}
	 */
	static #flatKeys(node, pattern, more = false) {
		const head = pattern[0];
		// a first look at the head alone: a bag's other keys cost one compare each
		const lead = head.endsWith('*') ? head.replace(/\*+$/, '') : `${head}[`;
		const found = [];
		for (const key in node) {
			if (Object.hasOwn(node, key) === false || key.startsWith(lead) === false || key.includes('[') === false) {
				continue;
			}
			const segments = Kernel.segments(key);
			const spelled = `${segments[0]}[${segments.slice(1).join('][')}]`;
			const counted = more ? segments.length > pattern.length : segments.length === pattern.length;
			if (spelled === key && counted && Kernel.#readsKeys(segments, pattern)) {
				found.push([key, segments]);
			}
		}
		
		return found;
	}
	
	/**
	 * Whether a flat key's first segments are ones `pattern` reads, one by one, as #walk() reads keys: a
	 * segment ending in `*` takes those with its prefix, an empty one (`[]`) any; the head, the name before the
	 * brackets ('' for none), only as spelled unless it ends in `*` — the PHP twin's readsKeys()
	 */
	static #readsKeys(segments, pattern) {
		return pattern.every((wanted, at) => {
			const prefix = wanted.replace(/\*+$/, '');
			if (prefix !== wanted) {
				return segments[at].startsWith(prefix);
			}
			
			return (wanted === '' && at > 0) || segments[at] === wanted;
		});
	}
	
	/** a JSON body's values at a dot path, `*` for any key or element */
	static pickJson(json, path, limit = Infinity) {
		if (json === null || typeof json !== 'object' || path === '') {
			return [];
		}
		const values = [];
		for (const node of Kernel.#walk([json], path.split('.'))) {
			Kernel.#leaves(node, values, limit);
			if (values.length >= limit) {
				break;
			}
		}
		
		return values;
	}
	
	/**
	 * The json-values target's values (TARGET_JSON_VALUES): every scalar of the JSON body as the json: target reads
	 * one, in the document's order; a document that is one string is that string. A body the kernel did not read whole
	 * has no document (Facts' json), so it gives none. Behind them the strings of the GraphQL documents the request
	 * carries (#documents()), each as its server hands it to the app (Graphql.strings()): written into a document, a
	 * value is no JSON value, and an escape of GraphQL's hides it from whoever reads the document as one text.
	 * JSON_VALUES_READ values in all, so the strings fill what the body's values leave, and Graphql.STRINGS_BYTES of
	 * documents at most: behind either a string is unread — the PHP twin's
	 *
	 * @returns {string[]}
	 */
	static jsonValues(facts) {
		const json = facts.json;
		const values = [];
		if (typeof json === 'string') {
			values.push(toBytes(json));
		} else if (json !== null && typeof json === 'object') {
			Kernel.#leaves(json, values, JSON_VALUES_READ);
		}
		const read = new Set();
		let bytes = Graphql.STRINGS_BYTES;
		for (const text of Kernel.#documents(facts)) {
			if (values.length >= JSON_VALUES_READ || bytes <= 0) {
				break;
			}
			// a batch that sends one document twenty times has it read once
			if (read.has(text)) {
				continue;
			}
			read.add(text);
			const part = text.length > bytes ? text.slice(0, bytes) : text;
			bytes -= part.length;
			values.push(...Graphql.strings(part, JSON_VALUES_READ - values.length));
		}
		
		return values;
	}
	
	/**
	 * The texts a request may carry a GraphQL document in, one after the other as they are asked for: the JSON body's
	 * own `query`, the `query` of each member one level down (a list of requests sent as one), then the request's own
	 * `query` parameter: in the address, in a form, or in the host's request bag (#requested()). A batch's document is
	 * the batch's to read, once: a sub-request reads its own alone. Whether one is a document, Graphql.strings() says —
	 * the PHP twin's documents()
	 */
	static *#documents(facts) {
		const json = facts.json;
		for (const node of json !== null && typeof json === 'object' ? [json, ...Object.values(json)] : []) {
			if (node !== null && typeof node === 'object' && Object.hasOwn(node, 'query') && typeof node.query === 'string') {
				yield toBytes(node.query);
			}
		}
		// the request's own: with the batch's, a batch of a thousand would read one document a thousand times
		yield* facts.kept('own:request:query', () => Kernel.#own('request:query', facts));
	}
	
	/**
	 * A json: target's values, walked once a request whichever rules name it: a document within JSON_CAP is walked
	 * whole — the PHP twin's
	 *
	 * @returns {string[]}
	 */
	static #jsonPicked(facts, name) {
		return facts.kept(`jsonPicked:${name}`, () => Kernel.pickJson(facts.json, name));
	}
	
	/** `a[b][c]` as [a, b, c]; '' as none */
	static segments(name) {
		if (name === '') {
			return [];
		}
		const at = name.indexOf('[');
		if (at === -1) {
			return [name];
		}
		
		return [name.slice(0, at), ...[...name.slice(at).matchAll(/\[([^\]]*)\]/g)].map((bracket) => bracket[1])];
	}
	
	/** the nodes the segments reach from the given ones; a segment ending in `*`, or empty, takes every key with that prefix */
	static #walk(nodes, segments) {
		for (const segment of segments) {
			const next = [];
			for (const node of nodes) {
				if (node === null || typeof node !== 'object') {
					continue;
				}
				if (segment === '' || segment.endsWith('*')) {
					const prefix = segment.replace(/\*+$/, '');
					for (const key in node) {
						if (Object.hasOwn(node, key) && key.startsWith(prefix)) {
							next.push(node[key]);
						}
					}
				} else if (Object.hasOwn(node, segment) && (Array.isArray(node) === false || segment !== 'length')) {
					// a list's length is no key of it, as it is none of PHP's array
					next.push(node[segment]);
				}
			}
			nodes = next;
		}
		
		return nodes;
	}
	
	/**
	 * Every scalar under a node, as the byte string a test reads — true '1',
	 * false and null '', as PHP casts them. A parsed value is text, never
	 * bytes already: `ééé` is six bytes in PHP, so it is here
	 */
	static #leaves(node, values, limit = Infinity) {
		const seen = new WeakSet();
		// each level's children and the next one to read, depth first in key order, without recursion: a framework's parse may
		// nest deeper than the call stack goes, and an object met again is not walked again
		const stack = [[[node], 0]];
		// until `values` holds `limit` of them: the rest is never built
		while (stack.length > 0 && values.length < limit) {
			const level = stack[stack.length - 1];
			if (level[1] === level[0].length) {
				stack.pop();
				continue;
			}
			const child = level[0][level[1]++];
			if (child !== null && typeof child === 'object') {
				if (seen.has(child) === false) {
					seen.add(child);
					stack.push([Object.values(child), 0]);
				}
				continue;
			}
			values.push(child === true ? '1' : child === false || child === null || child === undefined ? '' : toBytes(String(child)));
		}
	}
	
	/**
	 * decoded() once per request for a value and its steps, whichever rule reads them — a batch's thousand sub-requests
	 * carrying one value decode it once — built no further than the budget left, and no more of it handed over than the
	 * condition may test: the one value built past the limit is the sign of the cut, never a value read. A decode kept
	 * marks its value's length too (#decodedLength()), which the count asks before it hashes a long value. `meter` is
	 * decoded()'s, the count's
	 */
	static #decodedOnce(value, steps, facts, meter = null) {
		// one map a module set and steps, keyed by the value itself, whose hash the string keeps: a key built of the value
		// is a new string at every read, hashed again. A long value is kept by its hash, in a map of its own so no short
		// value can name it: an upload's 16 MiB as a key would be held for the request
		const kept = facts.keptShared(`decoded:${Kernel.#decodedBy(steps, facts)}`, () => ({short: new Map(), long: new Map()}));
		const long = value.length > FOLD_PASS_MIN;
		const [map, id] = long ? [kept.long, createHash('sha256').update(value, 'latin1').digest('base64')] : [kept.short, value];
		if (map.has(id) === false) {
			const limit = Math.min(DECODED_MAX, facts.remaining());
			const [values, cut] = Kernel.decoded(value, steps, facts.platforms, limit, meter, facts.limits().json_cap);
			// once a decode of this length is kept, the count looks for this one by its hash
			facts.keptShared(Kernel.#decodedLength(value, steps, facts), () => true);
			map.set(id, [values.slice(0, limit), cut]);
		}
		
		return map.get(id);
	}
	
	/**
	 * #decodedOnce() for the count (#given()): what judging kept costs nothing, anything else is decoded within what the
	 * count may still decode (Facts' spendSpared()), each value a step reads costing its length and SPARED_STEP_COST. A
	 * decode past that keeps nothing and reads as cut, as a value not read whole; a value too long for what is left is
	 * hashed only where a decode of its length was kept, so a long field judging never decoded costs the count nothing —
	 * the PHP twin's decodedCounted()
	 */
	static #decodedCounted(value, steps, facts) {
		if (value.length + SPARED_STEP_COST > facts.sparedRemaining() && facts.hasShared(Kernel.#decodedLength(value, steps, facts)) === false) {
			return [[], true];
		}
		try {
			return Kernel.#decodedOnce(value, steps, facts, (one) => {
				if (facts.spendSpared(one.length + SPARED_STEP_COST) === false) {
					throw new RangeError('past what the count may decode');
				}
			});
		} catch (error) {
			if (error instanceof RangeError) {
				return [[], true];
			}
			throw error;
		}
	}
	
	/** the modules and the steps a decode is kept under (#decodedOnce()) */
	static #decodedBy(steps, facts) {
		// written once a request for a condition's steps (the array is the key): each value read asks it, judged and counted
		return facts.kept(steps, () => `${facts.platforms.map((platform) => platform.name()).join(',')}\0${steps.join('\0')}`);
	}
	
	/** the key that says a decode of a value this long was kept, with these steps and modules: asked without hashing the value */
	static #decodedLength(value, steps, facts) {
		return `decodedLength:${value.length}\0${Kernel.#decodedBy(steps, facts)}`;
	}
	
	/**
	 * A value through the decode steps: every value the last step yields, and whether a step read only part of what
	 * it was given. url and base64 yield one or none; a step's values past `limit` are not built — one past it is,
	 * so the condition still sees there were more. `platforms` are the modules whose steps are read; `meter` is told
	 * each value before a step reads it, and throws to stop the decode (#decodedCounted())
	 */
	static decoded(value, steps, platforms = [], limit = DECODED_MAX, meter = null, jsonCap = JSON_CAP) {
		let values = [value];
		let cut = false;
		for (const given of steps) {
			const step = String(given);
			// the module that reads the step, found once for every value
			const platform = Ruleset.decoderOf(step, platforms);
			const next = [];
			for (const one of values) {
				meter?.(one);
				const room = limit + 1 - next.length;
				const [out, short] = Kernel.#step(step, one, platform, room, jsonCap);
				cut = cut || short || out.length > room;
				next.push(...out.slice(0, room));
				// the one past the limit is built, nothing beyond it
				if (next.length > limit) {
					cut = true;
					break;
				}
			}
			values = next;
		}
		
		return [values, cut];
	}
	
	/**
	 * One decode step over one value: the values it yields — none when it cannot read the value, at most `room` of a
	 * JSON document's — and whether it read only part of it (a module's step past its own bounds, a json step over a
	 * value past JSON_CAP or JSON_VALUES_MAX). A step none of the core's is the module's that decodes it; one no module given reads
	 * yields nothing
	 */
	static #step(step, value, platform = null, room = Infinity, jsonCap = JSON_CAP) {
		if (step === 'url') {
			// rawurldecode() keeps a `+`, urldecode() reads it as a space: an app decodes either way, so both are read where they differ
			return [[...new Set([Facts.decodeOnce(value), Facts.decodeOnce(value.replaceAll('+', ' '))])], false];
		}
		if (step === 'base64') {
			// as an app's base64_decode() reads it: whatever the value holds, its letters of the alphabet are decoded
			return [[Kernel.base64(value)], false];
		}
		if (step === 'json' || step.startsWith('json:')) {
			// not decoded past the cap or the count (Facts.jsonTooLarge()), as the PHP twin leaves a JSON body: a value costs the
			// request its decoding up to them, never a 9 MB value's; a text that opens with neither `{` nor `[` after JSON's
			// whitespace is no object or array at any length, so it yields nothing read whole (a non-strict base64 step turns
			// honest text into such bytes)
			if (Facts.jsonTooLarge(value, jsonCap)) {
				return [[], /^[ \t\n\r]*[{[]/.test(value)];
			}
			// an object or an array read as the json: target reads a body: a scalar or invalid JSON yields nothing, a document
			// nested past JSON_DEPTH is read only in part
			const [json, deep] = Kernel.jsonNested(value);
			if (json === null) {
				return [[], deep];
			}
			if (step === 'json') {
				const values = [];
				Kernel.#leaves(json, values, room);
				
				return [values, false];
			}
			
			return [Kernel.pickJson(json, step.slice('json:'.length), room), false];
		}
		
		return platform === null ? [[], false] : platform.decode(step, value);
	}
	
	/**
	 * A byte string as JSON the way the PHP twin's json_decode($value, true, JSON_DEPTH) reads it: UTF-8 only
	 * (a byte-order mark refused), an object or an array nested at most JSON_DEPTH - 1 deep; null for anything else
	 */
	static json(value) {
		return Kernel.jsonNested(value)[0];
	}
	
	/**
	 * json(), and whether the value is a document JSON.parse() reads but that nests past JSON_DEPTH - 1: what json()
	 * refuses there an app's JSON.parse() still reads — the PHP twin's jsonOf() and its depth error
	 *
	 * @returns {[any, boolean]}
	 */
	static jsonNested(value) {
		try {
			const text = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(Buffer.from(value, 'latin1'));
			// parsed plain first: a reviver runs out of stack on a nesting JSON.parse() alone reads
			const parsed = JSON.parse(text);
			if (parsed === null || typeof parsed !== 'object') {
				return [null, false];
			}
			if (Kernel.#nestsBelow(parsed, JSON_DEPTH - 1) === false) {
				return [null, true];
			}
			
			// an integer past 2^53 kept as its digits, as the PHP twin's (string) of an int or of JSON_BIGINT_AS_STRING writes it; only where a run of 16 digits may hold one
			return [/[0-9]{16}/.test(text) ? JSON.parse(text, Kernel.#exactInteger) : parsed, false];
		} catch {
			return [null, false];
		}
	}
	
	/** a JSON.parse() reviver: an integer literal no double holds exactly as its digits, anything else as parsed */
	static #exactInteger(key, value, context) {
		return typeof value === 'number' && Number.isSafeInteger(value) === false && /^-?[0-9]+$/.test(context?.source ?? '') ? context.source : value;
	}
	
	/** whether containers nest no deeper than `left` levels below this one; bounded, so no stack runs out */
	static #nestsBelow(node, left) {
		if (node === null || typeof node !== 'object') {
			return true;
		}
		if (left < 1) {
			return false;
		}
		
		return Object.values(node).every((child) => Kernel.#nestsBelow(child, left - 1));
	}
	
	/**
	 * base64_decode($value) of PHP, without strict, as an app calls it: every byte off the alphabet skipped, `=`
	 * wherever it stands too, a last lone letter dropped — the same bytes as strict for any value strict takes. The
	 * alphabet's bytes gathered in one pass, never a string for every run between two skipped bytes
	 */
	static base64(value) {
		const text = String(value);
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
	
	/**
	 * A literal test (contains, equals, prefix, suffix) over the values a decode step built, read at once over them
	 * joined by NUL: the index of the first value that passes, false for none, null where they are read one by one —
	 * fewer than two, another test, a NUL in the expected text, for equals, prefix and suffix a NUL in a value too, values
	 * whose bytes cost no less joined, or a budget left short of the read. It costs facts.spend() one for every
	 * JOINED_BYTES it reads up to the end of the value that passed, never more than the values up to it — the PHP twin's
	 * joinedRead()
	 */
	static #joinedRead(test, values, condition, facts) {
		const count = values.length;
		// asked once a value: fewer than two, or another test, are read one by one before the text is converted
		if (count < 2 || ['contains', 'equals', 'prefix', 'suffix'].includes(test) === false) {
			return null;
		}
		const text = typeof condition.value === 'string' ? toBytes(condition.value) : '';
		if (text.includes('\0')) {
			return null;
		}
		// a NUL inside a value would end it early for a test that reads its ends
		if (test !== 'contains' && values.some((value) => value.includes('\0'))) {
			return null;
		}
		const joined = values.join('\0');
		const cost = 1 + Math.floor(joined.length / JOINED_BYTES);
		// values of a KiB or more cost no less joined, and the join copies them; past the budget left they are read until it ends
		if (cost >= count || facts.remaining() < cost) {
			return null;
		}
		// a test that reads a value's ends finds them marked by the NUL beside them
		const [haystack, needle] = {
			contains: [joined, text],
			equals: ['\0' + joined + '\0', '\0' + text + '\0'],
			prefix: ['\0' + joined, '\0' + text],
			suffix: [joined + '\0', text + '\0'],
		}[test];
		// a long text folded in one pass over its bytes, as #matchBytes() folds one
		const folded = () => haystack.length >= FOLD_PASS_MIN ? foldedIndexOf(haystack, needle) : asciiLower(haystack).indexOf(asciiLower(needle));
		const at = condition.ci !== false ? folded() : haystack.indexOf(needle);
		if (at === -1) {
			facts.spend(cost);
			
			return false;
		}
		// the value the hit lies in, or begins after the NUL before it: the first whose end is not before the hit
		let index = 0;
		let end = values[0].length;
		while (end < at) {
			index++;
			end += 1 + values[index].length;
		}
		facts.spend(Math.min(index + 1, 1 + Math.floor(end / JOINED_BYTES)));
		
		return index;
	}
	
	/**
	 * passes(), where a test reads the whole of a long value whatever its condition names (WHOLE_TESTS): answered
	 * once per request for a value past REGEX_SUBJECT_CAP, however many rules ask, keyed by the value itself, past
	 * HASHED_MAX by its length (#keptAnswer()) — the PHP twin's passesOnce()
	 */
	static #passesOnce(test, value, condition, facts) {
		const host = facts.host();
		if (Kernel.WHOLE_TESTS.includes(test) === false || value.length <= REGEX_SUBJECT_CAP) {
			return Kernel.passes(test, value, condition, host);
		}
		const answers = facts.keptShared(`passesOnce:${test}:${test === 'has_markup' ? '' : host}`, () => new Map());
		
		return Kernel.#keptAnswer(answers, value, () => Kernel.passes(test, value, condition, host));
	}
	
	/**
	 * the answer `answers` keeps for `value`, else what `compute()` answers, kept: keyed by the value itself up to
	 * HASHED_MAX characters, past it by its length, the first value of each length alone, so a lookup compares one
	 * value at most; another value of a kept length is answered afresh, its read charged in full
	 */
	static #keptAnswer(answers, value, compute) {
		const key = value.length > HASHED_MAX ? value.length : value;
		const kept = answers.get(key);
		if (kept !== undefined && kept.value === value) {
			return kept.answer;
		}
		const answer = compute();
		if (kept === undefined) {
			answers.set(key, {value, answer});
		}
		
		return answer;
	}
	
	/** each condition's value as passes() reads it (#expectedOf()), kept while the condition lives */
	static #expected = new WeakMap();
	
	/**
	 * a condition's value as the bytes passes() tests by, read once while the condition lives: `text` its bytes and
	 * `lower` their ASCII fold, `items` and `lowers` the same of each text in a list (`in`, `not_in`)
	 */
	static #expectedOf(condition) {
		let expected = Kernel.#expected.get(condition);
		if (expected === undefined) {
			const value = condition.value;
			const text = typeof value === 'string' ? toBytes(value) : '';
			const items = Array.isArray(value) ? value.filter((item) => typeof item === 'string').map(toBytes) : [];
			expected = {text, lower: asciiLower(text), items, lowers: items.map(asciiLower)};
			Kernel.#expected.set(condition, expected);
		}
		
		return expected;
	}
	
	/** one byte-string value under one test — the literal ops fold ASCII, as a match rule's do */
	static passes(test, value, condition, host = '') {
		const ci = condition.ci !== false;
		const expected = condition.value;
		// the condition's bytes and their fold, kept per condition (#expectedOf())
		const {text, lower, items, lowers} = Kernel.#expectedOf(condition);
		// an ASCII fold keeps the length: a value of another length is never folded, however large
		const same = (bytes, folded, subject) => subject.length === bytes.length
			&& (ci ? asciiLower(subject) === folded : subject === bytes);
		const endsWith = () => value.length >= text.length
			&& same(text, lower, value.slice(value.length - text.length));
		const listed = () => items.some((item, at) => same(item, lowers[at], value));
		switch (test) {
			case 'equals': return same(text, lower, value);
			case 'in': return Array.isArray(expected) && listed();
			case 'not_in': return Array.isArray(expected) && listed() === false;
			case 'prefix': return Kernel.#matchBytes({op: 'prefix', value: text, ci}, value, null) !== null;
			case 'suffix': return endsWith();
			case 'contains': return Kernel.#matchBytes({op: 'contains', value: text, ci}, value, null) !== null;
			case 'regex': return Kernel.#matchBytes({op: 'regex', value: String(expected ?? ''), ci}, value, null) !== null;
			case 'not_prefix': return Kernel.#matchBytes({op: 'prefix', value: text, ci}, value, null) === null;
			case 'not_suffix': return endsWith() === false;
			case 'not_contains': return Kernel.#matchBytes({op: 'contains', value: text, ci}, value, null) === null;
			// only a pattern that ran over the whole value and did not match: one the engine refuses holds on nothing
			case 'not_regex': return Kernel.#regexes(String(expected ?? ''), value, ci) === false;
			// the value as given, or once percent-decoded, as an app that decodes it again would follow it
			case 'offsite': return Kernel.offsite(value, host) || Kernel.offsite(Facts.decodeOnce(value), host);
			// any inside address for a rule aimed at one parameter; a cloud's own service alone for a rule that reads them all, as a
			// sign-in's return address or the page a visitor came from honestly names the machine itself or a network's own host
			case 'inside': return Kernel.insideUrl(value, host) !== '' || Kernel.insideUrl(Facts.decodeOnce(value), host) !== '';
			case 'cloud_metadata':
				return Kernel.insideUrl(value, host) === Kernel.INSIDE_METADATA || Kernel.insideUrl(Facts.decodeOnce(value), host) === Kernel.INSIDE_METADATA;
			// an integer, optionally signed
			case 'numeric': return /^[+-]?[0-9]+$/.test(value);
			case 'not_numeric': return /^[+-]?[0-9]+$/.test(value) === false;
			case 'longer_than': return Number.isInteger(expected) && value.length > expected;
			case 'greater_than': return Number.isInteger(expected) && Kernel.#integer(value) !== null && Kernel.#integer(value) > expected;
			case 'less_than': return Number.isInteger(expected) && Kernel.#integer(value) !== null && Kernel.#integer(value) < expected;
			case 'has_quote': return /['"`]/.test(value);
			case 'has_markup': return Kernel.markup(value);
			default: return false;
		}
	}
	
	/**
	 * One rule over one byte-string subject: the fragment that matched, or
	 * null. A literal value reads as its UTF-8 bytes and folds ASCII only; a
	 * regex runs without u, m or s, its dots as PCRE reads them (pcreDots());
	 * a pattern the engine refuses matches nothing
	 */
	static match(rule, subject) {
		return Kernel.#matchBytes(rule.op === 'regex' ? rule : {...rule, value: toBytes(rule.value)}, Facts.bytes(subject), null);
	}
	
	/** match() over a subject that is bytes already; `lowered` its ASCII fold when the caller holds one */
	static #matchBytes(rule, subject, lowered) {
		const value = String(rule.value ?? '');
		const ci = rule.ci !== false;
		const folded = () => lowered ?? asciiLower(subject);
		switch (rule.op) {
			case 'equals':
				return (ci ? asciiLower(value) === folded() : value === subject) ? subject : null;
			case 'prefix':
				// the fold the caller holds, else the subject's head alone: a prefix reads no further
				return (ci ? (lowered ?? asciiLower(subject.slice(0, value.length))).startsWith(asciiLower(value)) : subject.startsWith(value))
					? subject.slice(0, value.length) : null;
			case 'contains': {
				const at = ci ? (lowered === null && subject.length >= FOLD_PASS_MIN ? foldedIndexOf(subject, value) : folded().indexOf(asciiLower(value)))
					: subject.indexOf(value);
				
				return at === -1 ? null : subject.slice(at, at + value.length);
			}
			case 'cidr':
				return Kernel.inCidr(value, subject) ? subject : null;
			case 'regex':
				return Kernel.#regexFind(value, ci, subject, false).found;
			default:
				return null;
		}
	}
	
	/** a value written as an integer of at most fifteen digits, signed or not, leading zeros allowed; null for anything else */
	static #integer(value) {
		return /^[+-]?0*[0-9]{1,15}$/.test(value) ? Number(value) : null;
	}
	
	/**
	 * Whether a value carries markup, as written or with its character references decoded (numeric ones to
	 * ASCII, the named ones markup is written with): a tag opener, an on…= handler after a space, a quote or a
	 * slash, or a javascript:, vbscript: or data: scheme at the start or after a quote, `=` or `(` whatever control
	 * characters and spaces stand between, as a browser reads a URL. A rule's test reads the value whole (no
	 * `seen`). The sensor's pass hands how many references it may still decode, `seen.references`, and those past
	 * it stay as written
	 */
	static markup(value, seen = null) {
		if (Kernel.#marked(value)) {
			return true;
		}
		const [decoded, wrote] = Kernel.#referencesDecoded(value, seen);
		
		// markup is written with few characters: where none of them was decoded, the text holds what it held
		return wrote && Kernel.#marked(decoded);
	}
	
	/** markup() for a text as it stands */
	static #marked(text) {
		if (/<[a-zA-Z!/?]/.test(text) || /[\x09-\x0d\x20"'`/]on[a-zA-Z]+[\x09-\x0d\x20]*=/i.test(text)) {
			return true;
		}
		
		// a scheme ends in a colon: without one there is none to find
		return text.includes(':') && Armed.SCHEME.test(text);
	}
	
	/**
	 * A value with its numeric character references to ASCII decoded, and the named ones markup is written with.
	 * Without `seen` every one; else as many numeric ones as `seen.references` counts, the rest left as written, and
	 * the named ones of the value while it counts one more. Returns the text and whether a character markup is
	 * written with was decoded
	 */
	static #referencesDecoded(value, seen = null) {
		if (value.includes('&') === false || (seen !== null && seen.references < 1)) {
			return [value, false];
		}
		const limit = seen === null ? Infinity : seen.references;
		const reference = new RegExp(Armed.NUMERIC_REFERENCE, 'g');
		const pieces = [];
		let wrote = false;
		let decoded = 0;
		let from = 0;
		// one reference at a time, so the walk ends with what is counted
		for (let found = reference.exec(value); found !== null && decoded < limit; found = reference.exec(value)) {
			const character = String.fromCharCode(found[1] !== undefined ? Number.parseInt(found[1], 16) : Number.parseInt(found[2], 10));
			wrote ||= Armed.MARKUP_CHARACTER.test(character);
			pieces.push(value.slice(from, found.index), character);
			from = found.index + found[0].length;
			decoded++;
		}
		const numeric = decoded === 0 ? value : pieces.join('') + value.slice(from);
		if (seen !== null) {
			seen.references -= decoded;
		}
		if ((seen !== null && seen.references < 1) || Armed.NAMED_REFERENCE.test(numeric) === false) {
			return [numeric, wrote];
		}
		let named = 0;
		const text = numeric.replace(/&(?:lt|gt|quot|apos|colon|lpar|rpar|tab|newline|amp);/gi, (written) => {
			const character = Armed.NAMED[written.toLowerCase()];
			wrote ||= Armed.MARKUP_CHARACTER.test(character);
			named++;
			
			return character;
		});
		if (seen !== null) {
			seen.references -= named;
		}
		
		return [text, wrote];
	}
	
	/**
	 * Whether a regex matches, as #matchBytes runs it: null when the engine refuses the pattern, or when no
	 * match in a subject cut at REGEX_SUBJECT_CAP says nothing of the rest (the PHP twin reads it whole)
	 */
	static #regexes(value, subject, ci) {
		const {found, unread} = Kernel.#regexFind(value, ci, subject, false);
		
		return unread ? null : found !== null;
	}
	
	/**
	 * A regex over a byte-string subject: `found`, the fragment it matched, null for none; `unread`, whether that
	 * answer is not known; `error`, whether the engine refused the pattern or threw (V8's backtrack stack runs out on
	 * `(ab)+c` over 16 MiB of `ab`). The floor is read whatever any budget left: a pattern without a quantifier
	 * (RegexGate.width()) reads the first `floor` bytes (all of a subject but a raw body's, #matched()), as V8 runs it in
	 * a line; any other a subject up to REGEX_SUBJECT_CAP whole, of a longer one its first `floor` bytes whole within
	 * Facts.spendRegex() — through V8's linear engine where it runs and takes the pattern, else up to REGEX_WHOLE_MAX
	 * weighted bytes (#weighted()) and REGEX_WHOLE_BYTES bytes — run alone, so no byte is read twice; else its first KiB,
	 * cut BEFORE the engine sees it, as REGEX_SUBJECT_CAP bounds the backtracking no flag can bound in V8, where a match
	 * answers before anything more is charged. Above the floor, with the request's `facts`, a lean pattern
	 * (RegexGate.lean()), and one without a quantifier past its floor, reads all of a subject within what the request may
	 * still spend (Facts.spendLean(), its own budget for a spelling or path reading beyond the URI decoded whole:
	 * `extra`), its bytes weighted by the pattern's cost (leanWeighted(), widthWeighted()), a lean one whose words name
	 * where its starts stand a start at a time around them where that does not fit (#wordsRead()); a quantified one
	 * whose every match opens with one word then reads it a start at a time (#wordRead()); where these end short, two words with one counted class between them
	 * (RegexGate.gap()) are read whole by their places from a pool of their own (#gapRead()); a lean read that weighs
	 * more than a share of what is left takes these two first (#sideRead(), HEAVY_READ_SHARE). Where the floor read a
	 * cut, no
	 * match leaves the value unread, as
	 * does a match the cut ended for a pattern that reads the subject's end. Before any of it, a subject without a byte
	 * of a set every match holds one of (RegexGate.needs()), or without any run every match holds one of whole
	 * (RegexGate.literals()), has no match, which a scan of it tells, charged to the lean budget as it reads
	 * (NEEDS_SCAN_BYTES) unless the lean read that follows weighs its bytes more. `whole` reads all of it, as an upload
	 * is read within its weight. `resolved`: the rule's pattern as #patternOf() keeps it, else looked up by its text
	 *
	 * @returns {{found: string|null, unread: boolean, error: boolean}}
	 */
	static #regexFind(value, ci, given, whole, facts = null, extra = false, floor = Infinity, resolved = null) {
		if (facts === null || given.length <= REGEX_SUBJECT_CAP) {
			return Kernel.#regexRead(value, ci, given, whole, facts, extra, floor, resolved);
		}
		// a long value is read once a request under one pattern: a thousand copies of one value cost one read, past
		// HASHED_MAX those of the first value of each length (#keptAnswer()) — the PHP twin's
		const answers = facts.keptShared(`regexFind:${ci ? 'i' : 'c'}${whole ? 'w' : ''}${extra ? 'x' : ''}:${floor}:${value}`, () => new Map());
		const read = () => Kernel.#regexRead(value, ci, given, whole, facts, extra, floor, resolved);
		
		return Kernel.#keptAnswer(answers, given, read);
	}
	
	/** #regexFind() itself, every time it is asked */
	static #regexRead(value, ci, given, whole, facts, extra, floor, resolved = null) {
		const {weighs, pattern} = resolved ?? Kernel.#resolved(value, ci);
		// a pattern V8 refuses is given up on
		if (pattern === null) {
			return {found: null, unread: true, error: true};
		}
		// a pattern whose every branch opens with `^` reads its reach and the byte after (a `\b` there) alone: the rest is
		// neither scanned nor charged, as the engine starts it once — the PHP twin's
		const subject = weighs.reach !== null && given.length > weighs.reach + 1 ? given.slice(0, weighs.reach + 1) : given;
		let {lacks, scanned} = weighs.needs.length === 0 ? {lacks: false, scanned: 0} : Kernel.#lacks(subject, weighs.needs);
		// a run every match holds whole, searched where every set was found, in the value folded once a request
		if (lacks === false && weighs.literals.length > 0) {
			const searched = Kernel.#lacksLiterals(subject, weighs.literals, facts);
			lacks = searched.lacks;
			scanned += searched.scanned;
		}
		// the scan is a read, charged unless a whole read charged below weighs each of its bytes more; what it found missing
		// answers whatever the budget left
		if (whole === false && facts !== null && scanned > 0 && (lacks || (weighs.lean === false && weighs.linear === false))) {
			facts.spendLean(Math.ceil(scanned / NEEDS_SCAN_BYTES), extra);
		}
		if (lacks) {
			return {found: null, unread: false, error: false};
		}
		const length = subject.length;
		// an upload is read whole within its weight, a value of a KiB whole, and a pattern without a quantifier reads its floor
		if (whole || length <= REGEX_SUBJECT_CAP || (weighs.linear && length <= floor)) {
			return Kernel.#regexRun(pattern, value, subject);
		}
		// without the request a quantified pattern reads the first KiB
		if (facts === null) {
			return Kernel.#regexRun(pattern, value, subject, weighs.linear ? null : REGEX_SUBJECT_CAP);
		}
		// a pattern without a quantifier: its first KiB, where a match answers at the floor's cost, then all of it within the
		// request's budget, else its first `floor` bytes
		if (weighs.linear) {
			const first = Kernel.#regexRun(pattern, value, subject, REGEX_SUBJECT_CAP);
			if (first.found !== null || first.error) {
				return first;
			}
			if (facts.spendLean(Kernel.widthWeighted(length, weighs), extra)) {
				return Kernel.#regexRun(pattern, value, subject);
			}
			
			return Kernel.#gapRead(Kernel.#regexRun(pattern, value, subject, floor), value, ci, subject, weighs, facts);
		}
		// any other: the floor's own read alone first, so no byte is read twice — its first `floor` bytes whole within the
		// request's budget, through V8's linear engine where it runs and takes the pattern, else of REGEX_WHOLE_BYTES and
		// REGEX_WHOLE_MAX weighted bytes at most
		const read = Math.min(length, floor);
		const linear = LINEAR_ENGINE ? Kernel.#linearRegex(value, ci, weighs.floor) : null;
		let cut = null;
		if (linear !== null && facts.spendRegex(read, true, extra, read * (LINEAR_WORK_BASE + LINEAR_WORK_ONCE * weighs.once))) {
			cut = Kernel.#regexRun(linear, value, subject, floor);
		} else {
			const weighted = Kernel.#weighted(read, value, ci);
			if (read <= REGEX_WHOLE_BYTES && weighted <= REGEX_WHOLE_MAX && facts.spendRegex(weighted, false, extra, weighted * WHOLE_WORK)) {
				cut = Kernel.#regexRun(pattern, value, subject, floor);
			}
		}
		// the floor's read answers where it read all of the value, found a match or failed; past its cut (a raw body's
		// BODY_CAP) no match reads on above the floor, as the PHP twin's regexFind() reads on past its first KiB
		if (cut !== null && (cut.unread === false || cut.error)) {
			return cut;
		}
		// else its first KiB, where a match answers at the floor's cost, whatever the rest would weigh; the floor's cut, where
		// it was read, stands for it, so those bytes are not run twice
		const first = cut ?? Kernel.#regexRun(pattern, value, subject, REGEX_SUBJECT_CAP);
		if (first.found !== null || first.error) {
			return first;
		}
		// above the floor a lean pattern reads all of it within the request's budget
		let sideFirst = false;
		if (weighs.lean) {
			const left = facts.leanLeft(extra);
			const weighted = Kernel.leanWeighted(subject, value, ci, left, facts);
			// a read weighing more than a share of what is left takes its cheaper ways first, from their own pools, and
			// reads whole only where they end short: one heavy rule leaves the rules after it their reads. An upload's
			// read past its weight has one pool for all three, so there the whole read comes first
			sideFirst = facts.readsUpload() === false && weighted > left / HEAVY_READ_SHARE;
			// its words' starts only while they cost less than its whole read, where that fits
			const cap = weighted <= left ? weighted : Infinity;
			const sided = sideFirst ? Kernel.#sideRead(first, value, ci, subject, weighs, facts, weighted, cap) : null;
			if (sided !== null) {
				return sided;
			}
			if (facts.spendLean(weighted, extra)) {
				return Kernel.#regexRun(pattern, value, subject);
			}
			// one whose words name where its starts stand reads them alone, within what is left (#wordsRead()),
			// unless a heavy read asked them above
			const worded = sideFirst ? null : Kernel.#wordsRead(value, ci, subject, weighs, facts, weighted);
			if (worded !== null) {
				return worded;
			}
			// the count read all that was left: no later read in this request counts again
			facts.spendLeanLeft();
		}
		// one whose every match opens with a word a start at a time, within what is left; one the gate reads at the floor alone
		// is not
		const opening = weighs.floor ? null : Kernel.#opening(value, ci);
		const worded = opening === null ? null : Kernel.#wordRead(value, ci, subject, opening, facts, extra);
		
		// where the first KiB alone was read, two words with one class between them are read whole by their places,
		// unless a heavy read asked them above
		return worded ?? (sideFirst ? first : Kernel.#gapRead(first, value, ci, subject, weighs, facts));
	}
	
	/**
	 * A heavy read's cheaper ways (#regexRead(), HEAVY_READ_SHARE): its words' starts (#wordsRead()) while they cost
	 * less than `cap`, what its whole read weighs where that fits, else its two words' places (#gapRead()), each from a
	 * pool of its own and each answering as the whole read would; null where it has neither or both end short — the
	 * PHP twin's sideRead()
	 *
	 * @returns {{found: string|null, unread: boolean, error: boolean}|null}
	 */
	static #sideRead(first, value, ci, subject, weighs, facts, weighted, cap) {
		const worded = Kernel.#wordsRead(value, ci, subject, weighs, facts, weighted, cap);
		if (worded !== null) {
			return worded;
		}
		// the gap's read hands back the read it was given where it ends short
		const gapped = Kernel.#gapRead(first, value, ci, subject, weighs, facts);
		
		return gapped === first ? null : gapped;
	}
	
	/**
	 * A pattern every match of which opens with one word (RegexGate.opening()) read whole a start at a time: each place
	 * the word stands, ASCII case folded, is one start, run anchored there (sticky); no other byte starts a match. A start
	 * is charged before it runs what it costs reading as far as it can, to the free byte past `bounded` of them or the
	 * subject's end (`under` at the power of two that reach rounds up to, or `cost` and `slope` a byte past
	 * RegexGate.RUN_COST_MAX), and WORD_START for it and for each search for a free byte. V8 has no match limit, so a start
	 * is paid whole or not run, where the PHP twin runs one paid in part on what is left. The first start that matches
	 * answers, as an unanchored run's leftmost match would. The search for the word's places and the one for the free bytes
	 * each read the subject once at most, charged before the first at LEAN_SCAN_BYTES, this kernel's own calibration of a
	 * V8 search: a class search over 8 MiB that finds no free byte takes 3.9 ms. Null where the request's budget ends
	 * first or the engine throws: the floor's answer stands — the PHP twin's wordRead()
	 *
	 * @returns {{found: string|null, unread: boolean, error: boolean}|null}
	 */
	static #wordRead(value, ci, subject, opening, facts, extra) {
		const length = subject.length;
		const {places, stops, sticky} = opening;
		if (facts.spendLean(Math.ceil(length / LEAN_SCAN_BYTES) * (stops === null ? 1 : 2), extra) === false) {
			return null;
		}
		// the free bytes found so far at or past the current start, in order, and how far the search for them has read
		let found = [];
		let next = 0;
		let searched = 0;
		places.lastIndex = 0;
		for (let place = places.exec(subject); place !== null; place = places.exec(subject)) {
			const at = place.index;
			places.lastIndex = at + 1;
			while (next < found.length && found[next] < at) {
				next++;
			}
			// the list keeps what starts to come may still need
			if (next > 4096) {
				found = found.slice(next);
				next = 0;
			}
			searched = Math.max(searched, at);
			let searches = 0;
			while (stops !== null && found.length - next <= opening.bounded && searched < length) {
				stops.lastIndex = searched;
				const stop = stops.exec(subject);
				searches++;
				searched = stop === null ? length : stop.index + 1;
				if (stop !== null) {
					found.push(stop.index);
				}
			}
			const end = found.length - next > opening.bounded ? found[next + opening.bounded] + 1 : length;
			// one start reads to that end at most: below RUN_COST_MAX it costs what a start reading the power of two that reach
			// rounds up to does, past it `slope` a byte more
			const reach = end - at;
			const cost = reach < RegexGate.RUN_COST_MAX ? opening.under[reach <= 1 ? 0 : (reach - 1).toString(2).length] ?? opening.cost
				: opening.cost + opening.slope * (reach - RegexGate.RUN_COST_MAX);
			const steps = cost + (1 + searches) * WORD_START;
			if (facts.spendLean(steps, extra) === false) {
				return null;
			}
			sticky.lastIndex = at;
			let match;
			try {
				match = sticky.exec(subject);
			} catch {
				return null;
			}
			if (match !== null) {
				return {found: match[0], unread: false, error: false};
			}
		}
		
		return {found: null, unread: false, error: false};
	}
	
	/**
	 * A pattern of two words with one counted class between them (RegexGate.gap(): `select.+from`) read whole where the
	 * read it has here ended short (`unread`) or weighs more than a share of what is left (HEAVY_READ_SHARE), from a
	 * pool of its own (Facts.spendGap()), so every other read, the reads by words' starts among them, reads as it would
	 * without it: each place the first word stands, ASCII case
	 * folded, in order, beside the second word's first place at least the class's `min` past it and the first byte past
	 * it the class leaves out. Where that place stands no further than that byte and within `max`, a match may start at
	 * the first word's place, and the pattern runs anchored there (sticky); nowhere else can one start. So the first run
	 * that matches answers, as the unanchored run's leftmost match would, and no such place left is no match. The words'
	 * searches and the search for the bytes the class leaves out each read the subject once at most, charged to each read
	 * in full at LEAN_SCAN_BYTES; each place of either word and each search for that byte GAP_PLACE and one more for every
	 * 8 bytes of the longer word, and a run the bytes it reads to that byte or `max`, each once more for every byte of the
	 * second word it tries there, and WORD_START for its call. A walk that passes what the pool may still spend stops, the
	 * rest of the pool paid: `read` stands, as where the engine throws — the PHP twin's gapRead()
	 *
	 * @returns {{found: string|null, unread: boolean, error: boolean}}
	 */
	static #gapRead(read, value, ci, subject, weighs, facts) {
		const gap = read.unread && read.error === false && weighs.gap !== null ? Kernel.#gapOf(value, ci, weighs) : null;
		const length = subject.length;
		if (gap === null || facts.spendGap(Math.ceil(length / LEAN_SCAN_BYTES) * 3) === false) {
			return read;
		}
		const {one, two, places, seconds, stops, sticky, min, max} = gap;
		const next = (from) => {
			seconds.lastIndex = from;
			const found = seconds.exec(subject);
			
			return found === null ? null : found.index;
		};
		// a place costs its search's call and step, and the compare of its word at it
		const weight = GAP_PLACE + Math.floor(Math.max(one.length, two.length) / 8);
		let left = facts.gapLeft();
		// what the walk counted since it last paid
		let cost = 0;
		let second = next(0);
		let stop = -1;
		places.lastIndex = 0;
		for (let place = places.exec(subject); place !== null && second !== null; place = places.exec(subject)) {
			const at = place.index;
			places.lastIndex = at + 1;
			cost += weight;
			const from = at + one.length;
			// the second word's first place the class can reach from here: one before it serves no later start either
			while (second !== null && second < from + min) {
				second = next(second + 1);
				cost += weight;
			}
			// the first byte past the first word the class leaves out, which holds for every start before it
			if (stop < from) {
				stops.lastIndex = from;
				const found = stops.exec(subject);
				stop = found === null ? length : found.index;
				// that search's call and step cost what a place's do
				cost += weight;
			}
			const fits = second !== null && second <= stop && (max === null || second <= from + max);
			// one run reads the class to that byte or its max, and tries the second word at each byte on its way back
			const steps = fits ? (Math.min(stop, max === null ? length : from + max) - at + two.length) * (1 + two.length) + WORD_START : 0;
			if (cost + steps > left) {
				facts.spendGap(left);
				
				return read;
			}
			if (fits === false) {
				continue;
			}
			if (facts.spendGap(cost + steps) === false) {
				return read;
			}
			cost = 0;
			left = facts.gapLeft();
			sticky.lastIndex = at;
			let match;
			try {
				match = sticky.exec(subject);
			} catch {
				return read;
			}
			if (match !== null) {
				return {found: match[0], unread: false, error: false};
			}
		}
		if (facts.spendGap(cost) === false) {
			return read;
		}
		
		return {found: null, unread: false, error: false};
	}
	
	static #gaps = new Map();
	
	/**
	 * what the read by the words' places and the class's stops (#gapRead()) runs for a pattern, asked once per pattern and
	 * case: the search for each word's places (`places`, `seconds`; ASCII case folded: without the `u` flag `i` folds no
	 * other byte to an ASCII one), the search for a byte the class leaves out (`stops`, past the subject's end where it
	 * leaves out none) and the pattern run where a start stands (`sticky`). The cache is dropped past 4096
	 */
	static #gapOf(value, ci, weighs) {
		const name = (ci ? 'i:' : ':') + value;
		let gap = Kernel.#gaps.get(name);
		if (gap === undefined) {
			const escaped = (bytes) => [...bytes].map((byte) => '\\x' + byte.charCodeAt(0).toString(16).padStart(2, '0')).join('');
			const pattern = compiled(value, ci, weighs.floor);
			gap = {...weighs.gap, places: new RegExp(escaped(weighs.gap.one), 'gi'), seconds: new RegExp(escaped(weighs.gap.two), 'gi'),
				stops: new RegExp(weighs.gap.stops === '' ? '[^\\s\\S]' : `[${escaped(weighs.gap.stops)}]`, 'g'), sticky: new RegExp(pattern.source, `${pattern.flags}y`)};
			if (Kernel.#gaps.size >= 4096) {
				Kernel.#gaps.clear();
			}
			Kernel.#gaps.set(name, gap);
		}
		
		return gap;
	}
	
	/**
	 * A lean pattern whose every match holds one of a few words (RegexGate.literals()) at most `back` bytes past its
	 * start (RegexGate.literalsBack()), read whole a start at a time where its whole run weighs more than the request
	 * may still spend, or more than a share of it (HEAVY_READ_SHARE) where this read costs less than the whole one
	 * (`cap`): each place a word stands, ASCII case folded, and each byte up to `back` before it that a match can
	 * start on (RegexGate.firstBytes()) is a start, each once and in order, run anchored there (sticky); no other byte
	 * starts a match. The first start that matches answers, as the unanchored run's leftmost match would. The count
	 * leanWeighted() made (`weighted`, past what was left) is charged as the work it did, its bytes and LEAN_COUNT a start
	 * it counted; the words' search, LEAN_SCAN_BYTES each, with the subject. Then the bytes as the whole run reads them
	 * (LEAN_SCAN_BYTES), the places and the starts are counted, each place WORD_START and each start what one of the
	 * whole run weighs, its runs too (#runOf()), and WORD_START for its call and the items its runs' count follows,
	 * and paid for before any start runs, as a whole run is: a count stops
	 * where it passes what the request may still spend, so a value of places runs no start the budget does not pay for.
	 * Null for any other pattern, where the request cannot pay (the caller then spends what is left, as for any value
	 * its whole run could not read), or where the engine throws: the floor's answer stands — the PHP twin's wordsRead()
	 *
	 * @returns {{found: string|null, unread: boolean, error: boolean}|null}
	 */
	static #wordsRead(value, ci, subject, weighs, facts, weighted, cap = Infinity) {
		const words = Kernel.#words(value, ci, weighs);
		if (words === null) {
			return null;
		}
		const length = subject.length;
		const scan = Math.ceil(length / LEAN_SCAN_BYTES);
		// a start of the whole run (leanWeighted()), its call aside
		const start = weighs.once + LEAN_BASE + LEAN_COUNT;
		const counted = weighs.first === null ? 0 : scan + Math.ceil((weighted - scan) / start) * LEAN_COUNT;
		// where its whole read fits, the way is taken only while it costs less than that read
		const paid = counted + scan * weighs.literals.length;
		if (paid > cap || facts.spendWords(counted) === false || facts.spendWords(paid - counted) === false) {
			return null;
		}
		const {places, sticky} = words;
		const first = weighs.first;
		const back = weighs.back;
		// the bytes as the whole run reads them; the starts in order, and what they and the places cost, counted no further
		// than the request can pay
		const starts = [];
		const entries = Kernel.#runEntries(subject, weighs.runs, facts);
		let cost = scan;
		// the count stops past the pool's rest, or past the cap beyond what was paid
		const left = Math.min(facts.wordsLeft(), cap - paid);
		let next = 0;
		places.lastIndex = 0;
		for (let place = places.exec(subject); place !== null; place = places.exec(subject)) {
			const at = place.index;
			places.lastIndex = at + 1;
			cost += WORD_START;
			for (let from = Math.max(next, at - back); from <= at; from++) {
				if (first === null || first.includes(subject[from])) {
					starts.push(from);
					cost += start + WORD_START + Kernel.#runOf(subject, from, weighs.runs, left - cost + 1, 0, entries);
				}
			}
			next = at + 1;
			if (cost > left) {
				return null;
			}
		}
		if (facts.spendWords(cost) === false) {
			return null;
		}
		for (const from of starts) {
			sticky.lastIndex = from;
			let match;
			try {
				match = sticky.exec(subject);
			} catch {
				return null;
			}
			if (match !== null) {
				return {found: match[0], unread: false, error: false};
			}
		}
		
		return {found: null, unread: false, error: false};
	}
	
	static #wordsOf = new Map();
	
	/**
	 * what the read by words' starts (#wordsRead()) runs for a pattern, asked once per pattern and case: the search for
	 * the places its words stand (`places`, ASCII case folded: without the `u` flag `i` folds no other byte to an ASCII
	 * one) and the pattern run where a start stands (`sticky`); null for a pattern it does not read — a lean one without
	 * a width, with words and a back-reach. The cache is dropped past 4096
	 */
	static #words(value, ci, weighs) {
		const name = (ci ? 'i:' : ':') + value;
		let words = Kernel.#wordsOf.get(name);
		if (words === undefined) {
			const escaped = (bytes) => [...bytes].map((byte) => '\\x' + byte.charCodeAt(0).toString(16).padStart(2, '0')).join('');
			const reads = weighs.literals.length > 0 && weighs.back !== null && weighs.lean && weighs.linear === false && weighs.floor === false;
			const pattern = reads ? compiled(value, ci) : null;
			words = reads ? {places: new RegExp(weighs.literals.map(escaped).join('|'), 'gi'), sticky: new RegExp(pattern.source, `${pattern.flags}y`)} : null;
			if (Kernel.#wordsOf.size >= 4096) {
				Kernel.#wordsOf.clear();
			}
			Kernel.#wordsOf.set(name, words);
		}
		
		return words;
	}
	
	static #openings = new Map();
	
	/**
	 * RegexGate.opening() asked once per pattern and case, with what the word read runs: the search for the word's places
	 * (`places`, ASCII case folded: without the `u` flag `i` folds no other byte to an ASCII one), the search for a free
	 * byte (`stops`, null where every byte is read) and the pattern run where a start stands (`sticky`); the cache is
	 * dropped past 4096 — the PHP twin's opening()
	 */
	static #opening(value, ci) {
		const name = (ci ? 'i:' : ':') + value;
		let opening = Kernel.#openings.get(name);
		if (opening === undefined) {
			const gated = RegexGate.opening(value, ci);
			const escaped = (bytes) => [...bytes].map((byte) => '\\x' + byte.charCodeAt(0).toString(16).padStart(2, '0')).join('');
			const pattern = compiled(value, ci);
			opening = gated === null ? null : {...gated, places: new RegExp(escaped(gated.word), 'gi'),
				stops: gated.free === '' ? null : new RegExp(`[${escaped(gated.free)}]`, 'g'), sticky: new RegExp(pattern.source, `${pattern.flags}y`)};
			if (Kernel.#openings.size >= 4096) {
				Kernel.#openings.clear();
			}
			Kernel.#openings.set(name, opening);
		}
		
		return opening;
	}
	
	/**
	 * One run over a subject's first `cut` bytes (all where null or past its end): `found`; `unread`, where the engine
	 * threw, a cut found nothing, or a match the cut ended for a pattern that reads the subject's end — `\.php$` must
	 * not match a value whose first KiB ends in .php; `error`, where the engine threw — the PHP twin's regexRun()
	 *
	 * @returns {{found: string|null, unread: boolean, error: boolean}}
	 */
	static #regexRun(pattern, value, subject, cut = null) {
		const end = cut !== null && cut < subject.length ? cut : null;
		let found;
		try {
			found = pattern.exec(end === null ? subject : subject.slice(0, end));
		} catch {
			return {found: null, unread: true, error: true};
		}
		// a cut that found nothing in a subject holding every set the pattern needs may hide a match past it
		if (found === null) {
			return {found: null, unread: end !== null, error: false};
		}
		if (end !== null && found.index + found[0].length >= end && readsTheEnd(value)) {
			return {found: null, unread: true, error: false};
		}
		
		return {found: found[0], unread: false, error: false};
	}
	
	/**
	 * whether a subject lacks every byte of one of the sets a pattern needs (RegexGate.needs()), and the bytes the scans
	 * read to tell: each byte's scan stops where it is found — the PHP twin's lacks()
	 *
	 * @returns {{lacks: boolean, scanned: number}}
	 */
	static #lacks(subject, needs) {
		let scanned = 0;
		for (const set of needs) {
			let held = false;
			for (const char of set) {
				const at = subject.indexOf(char);
				scanned += at === -1 ? subject.length : at + 1;
				held = held || at !== -1;
			}
			if (held === false) {
				return {lacks: true, scanned};
			}
		}
		
		return {lacks: false, scanned};
	}
	
	/**
	 * whether a subject holds none of the runs a pattern's every match holds one of (RegexGate.literals()), ASCII case
	 * folded, and the bytes the searches read: each stops where its run is found. With the request's `facts` the
	 * subject is folded once a request, whichever rule and run asks (#foldedChunk()) — the PHP twin's lacksLiterals()
	 *
	 * @returns {{lacks: boolean, scanned: number}}
	 */
	static #lacksLiterals(subject, literals, facts = null) {
		let scanned = 0;
		for (const literal of literals) {
			const at = Kernel.#literalAt(subject, literal, facts);
			if (at !== -1) {
				return {lacks: false, scanned: scanned + at + literal.length};
			}
			scanned += subject.length;
		}
		
		return {lacks: true, scanned};
	}
	
	/**
	 * where a run sits in a subject: one without a letter as it is, one with a letter in the subject's ASCII case folded
	 * (the gate names the run lowercase, ASCII alone), as PHP's stripos() — a chunk at a time (#foldedChunk()), then
	 * the bytes on either side of the chunk's end, so a run across two chunks is found where it starts, in the first
	 */
	static #literalAt(subject, literal, facts = null) {
		if (/[a-z]/.test(literal) === false) {
			return subject.indexOf(literal);
		}
		// how far a run that starts in one chunk can reach into the next
		const across = literal.length - 1;
		for (let start = 0; start < subject.length; start += LITERAL_CHUNK) {
			const at = Kernel.#foldedChunk(subject, start, facts).indexOf(literal);
			if (at !== -1) {
				return start + at;
			}
			// a run across the chunk's end: found in the bytes on either side of it, folded on their own
			const end = start + LITERAL_CHUNK;
			if (across > 0 && end < subject.length) {
				const from = Math.max(start, end - across);
				const seam = asciiLower(subject.slice(from, end + across)).indexOf(literal);
				if (seam !== -1) {
					return from + seam;
				}
			}
		}
		
		return -1;
	}
	
	/**
	 * a subject's LITERAL_CHUNK bytes from `start`, their ASCII case folded: with the request's `facts` folded once a
	 * request and kept by the subject (#keptAnswer()), so every rule and run searches the one fold
	 */
	static #foldedChunk(subject, start, facts) {
		const folds = facts === null ? null : facts.keptShared('literalFolds', () => new Map());
		const chunks = folds === null ? [] : Kernel.#keptAnswer(folds, subject, () => []);
		
		return chunks[start / LITERAL_CHUNK] ??= asciiLower(subject.slice(start, start + LITERAL_CHUNK));
	}
	
	/** each match rule's and vpatch condition's pattern as #resolved() answers it, kept while the rule lives */
	static #patterns = new WeakMap();
	
	/**
	 * a match rule's or a vpatch condition's pattern as its reads take it (#resolved()), resolved once while `owner`
	 * lives: a read asks no cache by the pattern's text, and a pull's revision, new objects, resolves its own
	 */
	static #patternOf(owner, value, ci) {
		let resolved = Kernel.#patterns.get(owner);
		if (resolved === undefined) {
			resolved = Kernel.#resolved(value, ci);
			Kernel.#patterns.set(owner, resolved);
		}
		
		return resolved;
	}
	
	/**
	 * a pattern's weighing (#weighs()) and its RegExp (compiled()), looked up by its text: the RegExp is null where V8
	 * refuses the pattern
	 *
	 * @returns {{weighs: object, pattern: RegExp|null}}
	 */
	static #resolved(value, ci) {
		const weighs = Kernel.#weighs(value, ci);
		try {
			return {weighs, pattern: compiled(value, ci, weighs.floor)};
		} catch {
			return {weighs, pattern: null};
		}
	}
	
	static #linears = new Map();
	
	/**
	 * what a pattern weighs, asked once per pattern: whether it holds no quantifier at all (RegexGate.width()), its
	 * cost with an unbounded quantifier as RUN_COST_MAX (RegexGate.cost()), one the gate cannot read as a `+`, its cost
	 * with an unbounded quantifier read once (`once`, what a byte of it costs where it runs in a line), and whether V8
	 * runs it in a line (RegexGate.lean()); its atoms where it holds no quantifier (`width`); the byte sets every match
	 * holds a byte of (`needs`, RegexGate.needs()), the words it holds one of whole (`literals`, RegexGate.literals())
	 * and how far into a match that word starts at most (`back`, RegexGate.literalsBack()); `gap`, two words with one
	 * counted class between them (RegexGate.gap()), kept for a pattern the gate keeps at the floor where its class is
	 * every byte or every byte but the newline, as V8 reads both alike there: such a pattern judges as the 1.0.3 kernel
	 * did unless the read by its words' places (#gapRead()) reads it whole within its pool; `floor`, whether the gate
	 * keeps it only at the floor (RegexGate.floorOnly()), which reads it by its width and cost alone: no reach, needs
	 * or literals, never lean; `runs`, what a start reads of its quantified items' runs, way by way
	 * (RegexGate.runs()). The cache is dropped past 4096
	 */
	static #weighs(value, ci) {
		const name = (ci ? 'i:' : ':') + value;
		let weighs = Kernel.#linears.get(name);
		if (weighs === undefined) {
			const width = RegexGate.width(value, ci);
			weighs = {linear: width !== null, width: width ?? 0, tried: RegexGate.tried(value, ci) ?? 0, reach: RegexGate.reach(value, ci),
				cost: RegexGate.cost(value, ci, RegexGate.RUN_COST_MAX) ?? RegexGate.RUN_COST_MAX,
				once: RegexGate.cost(value, ci, 1) ?? RegexGate.RUN_COST_MAX,
				lean: RegexGate.lean(value, ci),
				first: RegexGate.firstBytes(value, ci),
				runs: RegexGate.runs(value, ci),
				needs: RegexGate.needs(value, ci),
				literals: RegexGate.literals(value, ci),
				back: RegexGate.literalsBack(value, ci),
				gap: RegexGate.gap(value, ci),
				floor: false};
			// the walks' finer answers prove nothing of a pattern the gate refused: it reads as the floor reads, each byte at its cost
			if (RegexGate.floorOnly(value, ci)) {
				weighs = {...weighs, reach: null, once: weighs.cost, lean: false, first: null, needs: [], literals: [], back: null,
					gap: ['', '\n'].includes(weighs.gap?.stops) ? weighs.gap : null, floor: true};
			}
			// more than a ruleset holds (Ruleset.RULES_MAX, VPATCHES_MAX), so a pull's patterns stay weighed
			if (Kernel.#linears.size >= 4096) {
				Kernel.#linears.clear();
			}
			Kernel.#linears.set(name, weighs);
		}
		
		return weighs;
	}
	
	/** whether a pattern holds no quantifier at all (RegexGate.width()) */
	static #linear(value, ci) {
		return Kernel.#weighs(value, ci).linear;
	}
	
	/**
	 * bytes a pattern reads weighted by what one start of it costs, over RegexGate.RUN_COST_MAX and rounded up: one with
	 * `+` weighs them at least once (`\w+x` 1, `\w{1,4}\w+x` 4), one of counts alone by its cost (`\w{1,4}\w{1,4}x` 1/64).
	 * A start in a value shorter than RUN_COST_MAX reads no further than its end, so there an unbounded quantifier weighs
	 * the value's length: the cost is taken between the one that reads an unbounded quantifier once and the one that
	 * reads it RUN_COST_MAX times, in step with the length — never less than either would charge, as the cost grows at
	 * least that fast with the reach — the PHP twin's weighted()
	 */
	static #weighted(bytes, value, ci) {
		const weighs = Kernel.#weighs(value, ci);
		const cost = bytes >= RegexGate.RUN_COST_MAX ? weighs.cost
			: weighs.once + Math.ceil(Math.max(weighs.cost - weighs.once, 0) * bytes / RegexGate.RUN_COST_MAX);
		
		return Math.ceil(bytes * cost / RegexGate.RUN_COST_MAX);
	}
	
	/**
	 * a subject weighted for Facts.spendLean() under a lean pattern: each start its cost with every unbounded quantifier
	 * read once, plus LEAN_BASE. A pattern that names its few first bytes (RegexGate.firstBytes()) starts only on them:
	 * its starts are counted, each LEAN_COUNT more and the bytes its quantified items' runs can read from it, as V8
	 * reads a run and backtracks over it, with a byte for each item that count follows (#runOf()), and every other
	 * byte weighs an eighth (LEAN_SCAN_BYTES), so an honest body is weighed by the starts it holds, while one of starts
	 * or of long runs weighs no less; any other pattern starts on every byte. The count stops past `left`, what the
	 * request may still read; with the request's `facts` a run's ends are kept for it (#runEntries())
	 */
	static leanWeighted(subject, value, ci, left = Infinity, facts = null) {
		const weighs = Kernel.#weighs(value, ci);
		if (weighs.first === null || weighs.runs === null) {
			return subject.length * (weighs.once + LEAN_BASE);
		}
		const start = weighs.once + LEAN_BASE + LEAN_COUNT;
		const entries = Kernel.#runEntries(subject, weighs.runs, facts);
		let weighted = Math.ceil(subject.length / LEAN_SCAN_BYTES);
		for (const byte of weighs.first) {
			for (let at = subject.indexOf(byte); at !== -1 && weighted <= left; at = subject.indexOf(byte, at + 1)) {
				weighted += start + Kernel.#runOf(subject, at, weighs.runs, left - weighted + 1, 1, entries);
			}
		}
		
		return weighted;
	}
	
	/**
	 * the bytes a start at `at` reads in its lean pattern's runs (RegexGate.runs()), every way of it its start follows
	 * summed, as V8 tries each, and `itemWeight` for each item a way is followed by (#wayRead()): a way without a run
	 * reads none, and so does one where the last single item before its first run, or that run where its place tells
	 * it, finds none of its bytes, so most starts are told by a byte or two. Counted no further than `most` past the
	 * start; `entries` the kept ends of each way's runs (#runEntries()), null for none
	 */
	static #runOf(subject, at, ways, most, itemWeight, entries = null) {
		const end = Math.min(subject.length, at + most);
		let read = 0;
		for (let index = 0; index < ways.length; index++) {
			const way = ways[index];
			const lead = way.lead;
			if (lead === -1
				|| (lead > 0 && way.steps[lead - 1].table[subject.charCodeAt(at + lead - 1)] !== 1)
				|| (way.told && way.steps[lead].table[subject.charCodeAt(at + lead)] !== 1)) {
				continue;
			}
			read += Kernel.#wayRead(subject, at, way.steps, end, itemWeight, entries === null ? null : entries[index]);
		}
		
		return read;
	}
	
	/**
	 * one way of a start at `at` followed as far as it can read (#runOf()), up to `end`: the bytes its runs read, a run
	 * as many of its bytes as stand there up to its max, a single item its one byte, and `itemWeight` for each item it
	 * is followed by, the count's own work. A single item a run before it can hold may stand inside that run, where a
	 * backtracking start finds it, so the way is read on from where the runs ended: no later run reaches further from
	 * an earlier place. Any other single item that is not there ends the start. A run whose ends are kept (`runs`,
	 * #runEntries()) hops through them; one walked as far as its value is long has them measured, for every start and
	 * pattern after
	 */
	static #wayRead(subject, at, steps, end, itemWeight, runs = null) {
		let place = at;
		let read = 0;
		for (let index = 0; index < steps.length; index++) {
			const step = steps[index];
			read += itemWeight;
			if (step.one) {
				if (place < end && step.table[subject.charCodeAt(place)] === 1) {
					place++;
					continue;
				}
				if (step.swallowed) {
					continue;
				}
				break;
			}
			const stop = step.max === null ? end : Math.min(end, place + step.max);
			const from = place;
			const run = runs === null ? null : runs[index];
			if (run !== null && run.ends !== null) {
				while (place < stop && run.ends[place] !== 0) {
					place = Math.min(stop, place + run.ends[place]);
				}
			} else {
				while (place < stop && step.table[subject.charCodeAt(place)] === 1) {
					place++;
				}
				if (run !== null) {
					run.walked += place - from;
					// walked as far as the value is long: one pass measures every run of these bytes in it
					if (run.walked >= subject.length) {
						run.ends = Kernel.#runEnds(subject, step.table);
					}
				}
			}
			read += place - from;
		}
		
		return read;
	}
	
	/**
	 * the kept ends of `subject`'s runs for each run of each way (#wayRead()), shared this request by every pattern and
	 * start whose run reads the same bytes (RegexGate.runs()' `key`): each a count of what its runs walked and, once
	 * that reaches the value's length, its ends (#runEnds()). Kept by the value up to HASHED_MAX characters, past it by
	 * its length and its first and last #RUN_EDGE characters, one value a key, so a lookup compares one value at most;
	 * null without the request, or for another value of a kept key, whose runs are walked
	 */
	static #runEntries(subject, ways, facts) {
		if (facts === null) {
			return null;
		}
		const kept = facts.keptShared('runEnds', () => new Map());
		const edge = Kernel.#RUN_EDGE;
		const key = subject.length > HASHED_MAX
			? `${subject.length}:${subject.slice(0, edge)}:${subject.slice(-edge)}`
			: subject;
		let held = kept.get(key);
		if (held === undefined) {
			held = {value: subject, runs: new Map()};
			kept.set(key, held);
		}
		if (held.value !== subject) {
			return null;
		}
		
		return ways.map((way) => way.steps.map((step) =>
		{
			if (step.one) {
				return null;
			}
			let run = held.runs.get(step.key);
			if (run === undefined) {
				run = {walked: 0, ends: null};
				held.runs.set(step.key, run);
			}
			
			return run;
		}));
	}
	
	/** the characters at each end of a value past HASHED_MAX that key its kept run ends, beside its length */
	static #RUN_EDGE = 64;
	
	/**
	 * `subject`'s runs of the bytes `table` names, in one pass from its end: at each byte the bytes of the run left
	 * from it, 255 at most, so a longer run takes a hop each 255 bytes (#wayRead()); 0 at a byte outside it
	 */
	static #runEnds(subject, table) {
		const ends = new Uint8Array(subject.length + 1);
		for (let at = subject.length - 1; at >= 0; at--) {
			ends[at] = table[subject.charCodeAt(at)] === 1 ? Math.min(255, ends[at + 1] + 1) : 0;
		}
		
		return ends;
	}
	
	/**
	 * a subject's bytes weighted for Facts.spendLean() under a pattern without a quantifier: one each, and one more for
	 * every WIDTH_ATOMS of the atoms a start compares, every branch's (RegexGate.tried()) — every byte may start a match,
	 * as the visitor chooses the subject. The PHP twin counts the starts (its widthWeighted()): PCRE's interpreter takes
	 * 36 ms a MiB an atom, V8 at most a tenth of one
	 */
	static widthWeighted(bytes, weighs) {
		return bytes * (1 + Math.floor((weighs.tried ?? weighs.width) / WIDTH_ATOMS));
	}
	
	/**
	 * a URL with every tab and newline dropped: handed back where it holds none, else written in place over its bytes,
	 * as a global replace builds a string a match (`\tx` over 8 MiB: 330 ms and 320 MiB of heap)
	 */
	static #unbroken(text) {
		const first = text.search(/[\t\n\r]/);
		if (first === -1) {
			return text;
		}
		// a character past latin1 is no byte: the replace keeps it whole
		if (pastLatin1(text)) {
			return text.replace(/[\t\n\r]/g, '');
		}
		const source = Buffer.from(text, 'latin1');
		// written in place: the write never passes the read
		let written = first;
		for (let at = first; at < source.length; at++) {
			const byte = source[at];
			if (byte !== 0x09 && byte !== 0x0A && byte !== 0x0D) {
				source[written++] = byte;
			}
		}
		
		return source.toString('latin1', 0, written);
	}
	
	/**
	 * Whether a URL takes a browser to another host than `host`, read as a browser reads it: every tab and
	 * newline dropped, control characters and spaces at either end too; two slashes or backslashes in any mix
	 * open an authority, so does a special scheme with or without its slashes; any other scheme (javascript:,
	 * data:) leaves the site too. A relative path stays; an unknown `host` makes every authority another host's
	 */
	static offsite(url, host) {
		const stripped = Kernel.#unbroken(String(url));
		// control characters and spaces off either end by a scan, never an end-anchored replace over an inner run of them
		let start = 0;
		let end = stripped.length;
		while (start < end && stripped.charCodeAt(start) <= 0x20) {
			start++;
		}
		while (end > start && stripped.charCodeAt(end - 1) <= 0x20) {
			end--;
		}
		const cleaned = stripped.slice(start, end);
		const scheme = /^([a-zA-Z][a-zA-Z0-9+.\-]*):([\s\S]*)$/.exec(cleaned);
		if (scheme !== null) {
			if (SPECIAL_SCHEMES.includes(asciiLower(scheme[1])) === false) {
				return true;
			}
			
			return Kernel.#otherHost(Kernel.#authorityHost(scheme[2].replace(/^[\/\\]+/, '')), host);
		}
		if (/^[\/\\]{2}/.test(cleaned)) {
			return Kernel.#otherHost(Kernel.#authorityHost(cleaned.replace(/^[\/\\]+/, '')), host);
		}
		
		return false;
	}
	
	/** the host an authority names: up to its path, query or fragment, after any user part, without its port, lower case, no trailing dot */
	static #authorityHost(authority) {
		// up to the first separator, found once: a split makes a string of every segment, one a byte over a run of `/`
		const end = authority.search(/[\/\\?#]/);
		const head = end === -1 ? authority : authority.slice(0, end);
		const at = head.lastIndexOf('@');
		
		return Facts.hostOf(at === -1 ? head : head.slice(at + 1));
	}
	
	/** whether an authority's host is not the request's: an empty one counts as another, and so does every one when the request named none */
	static #otherHost(found, host) {
		return found === '' || found !== host;
	}
	
	static #linearRegexes = new Map();
	
	/**
	 * a pattern compiled for V8's linear engine once, its dots and spaces as PCRE reads them (its dots alone at the floor,
	 * #regex()) and, case-insensitive, its letters folded (asciiFold()); null where the engine refuses it. The cache is
	 * dropped past 200
	 */
	static #linearRegex(value, ci, floor = false) {
		const name = (floor ? 'f' : '') + (ci ? 'i:' : ':') + value;
		let pattern = Kernel.#linearRegexes.get(name);
		if (pattern === undefined) {
			const written = floor ? Kernel.pcreDots(value) : Kernel.pcreSpaces(Kernel.pcreDots(value));
			const source = ci ? Kernel.asciiFold(written) : written;
			try {
				pattern = source === null ? null : new RegExp(source, 'l');
			} catch {
				pattern = null;
			}
			if (Kernel.#linearRegexes.size > 200) {
				Kernel.#linearRegexes.clear();
			}
			Kernel.#linearRegexes.set(name, pattern);
		}
		
		return pattern;
	}
	
	/**
	 * A pattern written so that, without `i`, it matches what it matches with `i` over ASCII — the engine that takes
	 * no `i` (V8's linear one) runs it: a letter as both its cases (`[aA]`), a class written out again with each
	 * letter's and each range's other case, an escape naming a letter (`\x41`, an identity `\e`) as that letter;
	 * a group's name, a class escape (`\w`), a control escape (`\cJ`) and every byte past ASCII as they are, as
	 * PCRE without `u` folds ASCII alone. Null for a pattern it does not write: a back-reference, which `i` compares
	 * without case, a legacy octal escape, an inline flag group
	 */
	static asciiFold(pattern) {
		const letter = (code) => (code >= 0x41 && code <= 0x5A) || (code >= 0x61 && code <= 0x7A);
		const other = (code) => (code <= 0x5A ? code + 32 : code - 32);
		const hex = (code) => (code <= 0xFF ? '\\x' + code.toString(16).padStart(2, '0') : '\\u' + code.toString(16).padStart(4, '0'));
		// an escape at `at` (the backslash): the code point it names and its length, or a class escape (`code` null), or null for one it does not write
		const escape = (at, inClass) => {
			const next = pattern[at + 1] ?? '';
			const simple = {n: 0x0A, r: 0x0D, t: 0x09, f: 0x0C, v: 0x0B};
			if ('dDwWsS'.includes(next) && next !== '') {
				return {code: null, length: 2};
			}
			if ((next === 'b' || next === 'B') && inClass === false) {
				return {code: null, length: 2};
			}
			if (next === 'b') {
				return {code: 0x08, length: 2};
			}
			if (Object.hasOwn(simple, next)) {
				return {code: simple[next], length: 2};
			}
			if (next === '0') {
				return /[0-9]/.test(pattern[at + 2] ?? '') ? null : {code: 0, length: 2};
			}
			if (/[1-9k]/.test(next) || next === '') {
				return null;
			}
			if (next === 'c') {
				return /[A-Za-z]/.test(pattern[at + 2] ?? '') ? {code: pattern.charCodeAt(at + 2) % 32, length: 3} : null;
			}
			const digits = next === 'x' ? 2 : (next === 'u' ? 4 : 0);
			const named = pattern.slice(at + 2, at + 2 + digits);
			if (digits > 0 && named.length === digits && /^[0-9a-fA-F]+$/.test(named)) {
				return {code: Number.parseInt(named, 16), length: 2 + digits};
			}
			// an identity escape: the character itself, `\x` without its digits an `x`
			return {code: pattern.charCodeAt(at + 1), length: 2};
		};
		let out = '';
		let at = 0;
		while (at < pattern.length) {
			const char = pattern[at];
			if (char === '\\') {
				const read = escape(at, false);
				if (read === null) {
					return null;
				}
				out += read.code !== null && letter(read.code) ? `[${hex(read.code)}${hex(other(read.code))}]` : pattern.slice(at, at + read.length);
				at += read.length;
				continue;
			}
			if (char === '(' && pattern[at + 1] === '?') {
				// a group's own syntax and its name as written; an inline flag group is no syntax this writes
				const head = /^\(\?(?::|=|!|<=|<!|<[A-Za-z_$][A-Za-z0-9_$]*>)/.exec(pattern.slice(at));
				if (head === null) {
					return null;
				}
				out += head[0];
				at += head[0].length;
				continue;
			}
			if (char === '[') {
				const negated = pattern[at + 1] === '^';
				let inner = at + (negated ? 2 : 1);
				const items = [];
				const added = new Set();
				// `[]` matches nothing and `[^]` anything: no letter of theirs to fold
				while (inner < pattern.length && pattern[inner] !== ']') {
					let from;
					if (pattern[inner] === '\\') {
						const read = escape(inner, true);
						if (read === null) {
							return null;
						}
						from = {code: read.code, text: pattern.slice(inner, inner + read.length)};
						inner += read.length;
					} else {
						const code = pattern.charCodeAt(inner);
						from = {code, text: hex(code)};
						inner++;
					}
					// a range, unless the dash ends the class or a class escape stands on either side of it
					if (from.code !== null && pattern[inner] === '-' && pattern[inner + 1] !== ']' && inner + 1 < pattern.length) {
						let to;
						if (pattern[inner + 1] === '\\') {
							const read = escape(inner + 1, true);
							if (read === null) {
								return null;
							}
							to = read.code === null ? null : {code: read.code, length: read.length};
						} else {
							to = {code: pattern.charCodeAt(inner + 1), length: 1};
						}
						if (to !== null) {
							items.push(`${hex(from.code)}-${hex(to.code)}`);
							for (const [low, high] of [[0x41, 0x5A], [0x61, 0x7A]]) {
								for (let code = Math.max(low, from.code); code <= Math.min(high, to.code); code++) {
									added.add(other(code));
								}
							}
							inner += 1 + to.length;
							continue;
						}
					}
					items.push(from.code === null ? from.text : hex(from.code));
					if (from.code !== null && letter(from.code)) {
						added.add(other(from.code));
					}
				}
				if (inner >= pattern.length) {
					return null;
				}
				// the other cases added as runs, `\x41-\x46` and not six escapes
				const runs = [];
				for (const code of [...added].sort((a, b) => a - b)) {
					const last = runs.at(-1);
					if (last !== undefined && last[1] === code - 1) {
						last[1] = code;
					} else {
						runs.push([code, code]);
					}
				}
				out += '[' + (negated ? '^' : '') + items.join('') + runs.map(([low, high]) => (low === high ? hex(low) : `${hex(low)}-${hex(high)}`)).join('') + ']';
				at = inner + 1;
				continue;
			}
			// a code unit at a time, as a pattern without `u` reads one
			const code = pattern.charCodeAt(at);
			out += letter(code) ? `[${char}${String.fromCharCode(other(code))}]` : char;
			at++;
		}
		
		return out;
	}
	
	/**
	 * A pattern with every `.` outside a class written `[^\n]`: PCRE's dot
	 * without the `s` flag, every byte but the newline, where V8's also
	 * leaves out `\r` — so `union.select` holds on `union\rselect` here as on
	 * a PHP site. An escaped dot and one inside a class stay literal
	 */
	static pcreDots(value) {
		let out = '';
		let inClass = false;
		for (let at = 0; at < value.length; at++) {
			const char = value[at];
			// an escape and the byte it escapes, as written
			if (char === '\\') {
				out += value.slice(at, at + 2);
				at++;
				continue;
			}
			if (inClass) {
				inClass = char !== ']';
			} else if (char === '[') {
				inClass = true;
			} else if (char === '.') {
				out += '[^\\n]';
				continue;
			}
			out += char;
		}
		
		return out;
	}
	
	/**
	 * A pattern with `\s` written as the six bytes PCRE reads without `u` — `[\t\n\x0b\f\r ]`, inside a class as those
	 * members — and `\S` outside a class as their negation: V8's own `\s` holds 0xA0 too, so `\sselect` would hold on
	 * a no-break space (0xC2 0xA0) and `union\S+select` pass it, where a PHP site reads them apart. The gate refuses `\S`
	 * inside a class (RegexGate.refusal()), which no class can hold written out; an escaped backslash stays one
	 */
	static pcreSpaces(value) {
		const spaces = '\\t\\n\\x0b\\f\\r ';
		let out = '';
		let inClass = false;
		for (let at = 0; at < value.length; at++) {
			const char = value[at];
			if (char === '\\') {
				const next = value[at + 1] ?? '';
				if (next === 's') {
					out += inClass ? spaces : `[${spaces}]`;
				} else if (next === 'S' && inClass === false) {
					out += `[^${spaces}]`;
				} else {
					out += value.slice(at, at + 2);
				}
				at++;
				continue;
			}
			if (inClass) {
				inClass = char !== ']';
			} else if (char === '[') {
				inClass = true;
				// a `]` or `^]` first in a class is a member, not its end
				const lead = value.startsWith('^', at + 1) ? 2 : 1;
				if (value[at + lead] === ']') {
					out += value.slice(at, at + lead + 1);
					at += lead;
					continue;
				}
			}
			out += char;
		}
		
		return out;
	}
	
	/** an address in a prefix (`10.0.0.0/8`, `2001:db8::/32`) or equal to a bare one — v4 and v6, never a name */
	static inCidr(cidr, address) {
		cidr = String(cidr).trim();
		const slash = cidr.indexOf('/');
		const prefix = Kernel.pack(slash === -1 ? cidr : cidr.slice(0, slash));
		const packed = Kernel.pack(String(address).trim());
		if (prefix === null || packed === null || prefix.length !== packed.length) {
			return false;
		}
		const max = prefix.length * 8;
		// no prefix length: the whole address must be equal
		let bits = max;
		if (slash !== -1) {
			const given = cidr.slice(slash + 1);
			if (/^\d{1,3}$/.test(given) === false || Number(given) > max) {
				return false;
			}
			bits = Number(given);
		}
		for (let i = 0; i < packed.length && bits > 0; i++, bits -= 8) {
			const mask = bits >= 8 ? 0xFF : (0xFF << (8 - bits)) & 0xFF;
			if ((packed[i] & mask) !== (prefix[i] & mask)) {
				return false;
			}
		}
		
		return true;
	}
	
	/** an address as its bytes (4 or 16), like inet_pton — a v6 address with a v4 tail included; null for anything else */
	static pack(address) {
		if (isIPv4(address)) {
			return Uint8Array.from(address.split('.').map(Number));
		}
		if (isIPv6(address) === false || address.includes('%')) {
			return null;
		}
		let text = address;
		const tail = [];
		const last = text.slice(text.lastIndexOf(':') + 1);
		if (last.includes('.')) {
			// a v4 tail (::ffff:1.2.3.4) is the last two words
			const v4 = last.split('.').map(Number);
			tail.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
			text = text.slice(0, text.length - last.length);
			if (text.endsWith('::') === false) {
				text = text.slice(0, -1);
			}
		}
		const halves = text.split('::');
		if (halves.length > 2) {
			return null;
		}
		const parse = (part) => (part === '' ? [] : part.split(':').map((hex) => Number.parseInt(hex, 16)));
		const left = parse(halves[0]);
		const right = halves.length === 2 ? parse(halves[1]) : [];
		// the zero words `::` stands for; without `::` all eight words must be written
		const fill = 8 - tail.length - left.length - right.length;
		if (halves.length === 1 ? fill !== 0 : fill < 0) {
			return null;
		}
		const words = [...left, ...new Array(fill).fill(0), ...right, ...tail];
		const bytes = new Uint8Array(16);
		words.forEach((word, index) => {
			bytes[index * 2] = (word >> 8) & 0xFF;
			bytes[index * 2 + 1] = word & 0xFF;
		});
		
		return bytes;
	}
	
	#log(line) {
		try {
			this.logger?.('[shield] ' + line);
		} catch {
			// a logger that throws is ignored
		}
	}
}

/**
 * Koa: judged before the routes; a block is answered here (403, or 429 with
 * Retry-After) and next() is never called. `consent` is a Consent or a
 * function of ctx returning one; `authed` / `user` functions of ctx say who
 * is asking (a user-keyed rate rule counts `user`; '' skips it). Mount it
 * after the body parser if body rules should see the body.
 *
 * `authed` answers synchronously, before next(), and only `true` counts:
 * mount the Shield after the session or token middleware that knows the
 * user, and pass `() => false` on a site nobody signs in to. Building the
 * middleware tells the kernel whether it was given (Kernel.callerTold()), and
 * every pull says so: without it codesafe serves the threat addresses to be
 * counted, never refused, since a signed-in visitor behind a listed address
 * could not be told apart. Build it before kernel.schedule(), whose first
 * pull goes at once, or give the Kernel `callerTold` itself.
 *
 * `session` is a function of ctx answering true when the session cookie
 * signed the caller in and false when a token or another credential the
 * client sends itself did (Facts' session). A machine's block that names a
 * capability (its trial) is stepped back on this site only by a capable
 * caller it answers true for: a script holding a token sets whatever
 * Sec-Fetch-Site it likes. Without it nothing is stepped back.
 *
 * `ip` is a function of ctx returning the visitor's address. The default is
 * the socket's peer (ctx.req.socket.remoteAddress) — NEVER Koa's ctx.ip:
 * under `app.proxy = true` that is the LEFT-most X-Forwarded-For entry,
 * written by the visitor, so an ip rule and an ip-keyed rate rule would read
 * whatever the request claimed (a fresh address per request walks past
 * both). Behind a proxy, pass codesafe-client's clientAddress, which reads
 * the header only from init's trustedProxies and walks it right to left:
 *
 *   koaShield(kernel, {consent, ip: (ctx) => clientAddress(ctx.req)})
 *
 * `options` is what a platform module reads of the host, by the module's own
 * key, handed to every Facts the middleware builds (Facts' options). In front
 * of a WordPress whose REST prefix is not wp-json, name it, or a `rest`
 * condition looks for the route under wp-json and never finds it:
 *
 *   koaShield(kernel, {consent, options: {[Wordpress.OPTION_REST_PREFIX]: 'api'}})
 *
 * A request's reports wait for its response (handled()): they go when
 * ctx.res is finished — koa writes the answer after the whole chain, a thrown
 * handler's status included — with that status and one trace id (the
 * traceparent's, else a new one), or without a status when the visitor left
 * first or REPORT_WAIT_MS passed before an answer began.
 *
 * Where the host says who is signed in (`authed`), an answer no page cache keeps carries codesafe's decoy path in the
 * header X-Debug-Link for a caller who is not (Kernel's bait()): a request that is neither GET nor HEAD, or a status
 * from 400 on, never a redirect. `folder` is the folder the app is served under, '' at its host's root. The app's
 * robots answer disallows the same path: `Disallow: ${folder}${kernel.decoy(consent)}`.
 */
/**
 * What a virtual patch reads off a framework's request: the parsed body as
 * the form (a form) or the JSON document (JSON, as the core and the platform
 * modules given read a type, and a document the app's parser took under any
 * other type that is no form's: the PHP twin reads the input as a document
 * whatever its type) — never a body kept as bytes or as text, which
 * is no parsed one — the cookies (as a module reads the header, else parsed, or off the header), the
 * uploads' client names (koa-body / formidable, multer)
 */
export function requestBags(contentType, parsed, cookies, cookieHeader, files, platforms = []) {
	// bytes a host kept (express.raw(), a raw body on koa) are the body as sent, which the kernel reads itself
	const isObject = parsed !== null && typeof parsed === 'object' && bytesOf(parsed) === null;
	const isForm = formType(contentType);
	const isJson = jsonType(contentType, platforms);
	// a parser set to read every type: what it took is the document; an empty one is what a parser leaves where it read
	// nothing. Asked of a type that is neither a form's nor JSON alone: it lists every key of the document
	const isTaken = () => isForm === false && isObject && Object.keys(parsed).length > 0;
	
	// a module that says how its app reads a Cookie header reads the header: never the framework's reading of it
	const reader = platformsOf(platforms).find((one) => typeof one.parseCookies === 'function');
	const read = reader === undefined ? null : asked(() => reader.parseCookies(cookieHeader), null);
	
	return {
		form: isForm && isObject ? parsed : {},
		json: (isJson && isObject) || isTaken() ? parsed : null,
		cookies: read !== null && typeof read === 'object' ? read : (cookies !== null && typeof cookies === 'object' ? cookies : parseCookies(cookieHeader)),
		files: uploadNames(byField(files ?? {})),
	};
}

/**
 * A Cookie header as name => value, the first of a repeated name; a value URL-decoded as PHP's rawurldecode() does it,
 * byte by byte: every escape decodes and a `%` that begins none stays, where decodeURIComponent() throws and leaves
 * an encoded quote encoded
 */
export function parseCookies(header) {
	const cookies = {};
	for (const pair of String(header ?? '').split(';')) {
		const at = pair.indexOf('=');
		const name = (at === -1 ? pair : pair.slice(0, at)).trim();
		if (name === '' || Object.hasOwn(cookies, name)) {
			continue;
		}
		const raw = at === -1 ? '' : pair.slice(at + 1).trim();
		const decoded = Facts.decodeOnce(raw);
		// a header is bytes, one a character: the bags hold text
		cookies[name] = pastLatin1(decoded) ? decoded : fromBytes(decoded);
	}
	
	return cookies;
}

/**
 * A framework's uploads as the kernel reads their contents: the keys it reads each by, nested as uploadNames() nests
 * the names, and a reader that takes one whole — off its temp file (formidable's filepath, or path in its first
 * versions; multer's path; express-fileupload's tempFilePath) or its buffer (multer's memory storage,
 * express-fileupload's data) — and answers the length of one longer than the kernel asks for without reading it; an
 * upload only a stream holds is no answer
 */
export function uploadReading(files) {
	const found = new Map();
	const keys = (node, prefix) => {
		if (Array.isArray(node)) {
			return node.map((file, index) => keys(file, prefix === '' ? String(index) : `${prefix}[${index}]`));
		}
		if (node === null || typeof node !== 'object') {
			return '';
		}
		// a file, as uploadNames() tells one: it has a name
		if (typeof (node.originalFilename ?? node.originalname ?? node.filename ?? node.name) === 'string') {
			found.set(prefix, node);
			
			return prefix;
		}
		
		return Object.fromEntries(Object.entries(node).map(([field, file]) => [field, keys(file, prefix === '' ? field : `${prefix}[${field}]`)]));
	};
	
	const fileReader = (key, max, head = false) => (found.has(key) ? readUpload(found.get(key), max, head) : null);
	
	return {uploads: keys(byField(files ?? {}), ''), fileReader};
}

/**
 * A list of files that each name their field (multer's array() and any()) as the fields they came in, each a list in
 * the order sent, as PHP nests `photos[]`: a vpatch names the field, never a position; anything else as it is
 */
const byField = (files) => {
	if (Array.isArray(files) === false || files.length === 0 || files.every((file) => typeof file?.fieldname === 'string') === false) {
		return files;
	}
	const fields = new Map();
	for (const file of files) {
		fields.set(file.fieldname, [...(fields.get(file.fieldname) ?? []), file]);
	}
	
	return Object.fromEntries(fields);
};

/** one upload's bytes when it is at most `max` long, else its length, unread; null where only a stream holds them */
const readUpload = (file, max, head = false) => {
	const path = [file.filepath, file.tempFilePath, file.path].find((one) => typeof one === 'string' && one !== '');
	if (path !== undefined) {
		const fd = openSync(path, 'r');
		try {
			const size = fstatSync(fd).size;
			// its head: the first `max` bytes of a longer one (Facts.fileHead())
			if (head === true && size > max) {
				const bytes = Buffer.alloc(max);
				
				return bytes.subarray(0, readSync(fd, bytes, 0, max, 0));
			}
			
			// longer than the test may read: the length answers, the bytes stay on disk
			return size > max ? size : readFileSync(fd);
		} finally {
			closeSync(fd);
		}
	}
	const buffer = file.buffer ?? file.data;
	if (buffer instanceof Uint8Array === false) {
		return null;
	}
	if (buffer.length > max) {
		return head === true ? buffer.subarray(0, max) : buffer.length;
	}
	
	return buffer;
};

/** uploads as their client names — formidable's originalFilename, multer's originalname, a plain name — nested as given */
function uploadNames(files) {
	if (Array.isArray(files)) {
		return files.map((file) => uploadNames(file));
	}
	if (files === null || typeof files !== 'object') {
		return '';
	}
	const name = files.originalFilename ?? files.originalname ?? files.filename ?? files.name;
	if (typeof name === 'string') {
		return name;
	}
	
	return Object.fromEntries(Object.entries(files).map(([field, file]) => [field, uploadNames(file)]));
}

/**
 * ms a request's reports wait for its response (handled()) before they go without it: PHP's default
 * max_execution_time, past which php-library's shutdown flush would have sent them
 */
export const REPORT_WAIT_MS = 30000;

/**
 * ms a request waits for its second look after its caller left before the app began its answer (lookKept()): the
 * chain that caller started still runs, and what the second look says of the request is what is counted and reported
 */
export const LOOK_WAIT_MS = 5000;

/** how many requests of a kernel wait so at a time: one past it is settled at once, so callers who leave fill no memory */
export const LOOKS_WAITING_MAX = 1000;

/**
 * The trace id of a W3C traceparent header (`00-<32 hex>-<16 hex>-<2 hex>`), null when it is absent or malformed —
 * php-library's Trace::fromTraceparent(), rule for rule
 */
export function traceOf(header) {
	const [version = '', traceId = '', parentId = '', flags = ''] = String(header ?? '').trim().toLowerCase().split('-');
	if (/^[0-9a-f]{2}$/.test(version) === false || version === 'ff'
		|| /^[0-9a-f]{32}$/.test(traceId) === false || /^0+$/.test(traceId)
		|| /^[0-9a-f]{16}$/.test(parentId) === false || /^0+$/.test(parentId)
		|| /^[0-9a-f]{2}$/.test(flags) === false) {
		return null;
	}
	
	return traceId;
}

/** the browser's Fetch Metadata a report carries (fetchOf()) */
export const FETCH_HEADERS = ['sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-dest', 'sec-fetch-user'];

/** a Fetch Metadata value's characters at most: each is a short token */
export const FETCH_VALUE_MAX = 32;

/**
 * FETCH_HEADERS out of a request's headers (lowercase names), each value a token — lowercase, nothing but
 * [a-z0-9?-], FETCH_VALUE_MAX characters; a header without a token is left out. codesafe reads them to tell a
 * request a page on another site made a visitor's browser send (an image, a script) from one the visitor or a
 * scanner sent; codesafe-client keeps the same on its own reports
 */
export function fetchOf(headers) {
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
 * kernel.handle() with the kernel's reports held until `res` is done (deferred()), then handed to its sender with the
 * status the site answered, one trace id for the request and the browser's Fetch Metadata (fetchOf()) — what
 * php-library's sender adds at its shutdown flush — so a request's reports reach codesafe together and read as one
 * request. A kernel without a sender, or a response that is no emitter, reports at once, as handle() does
 */
function handled(kernel, facts, consent, res, traceparent) {
	return reporting(kernel, facts, res, () => traceOf(traceparent) ?? randomBytes(16).toString('hex'), () => kernel.handle(facts, consent));
}

/**
 * `work` run with the kernel's reports held until `res` is done (deferred()) and then handed to its sender, as
 * handled() says. `trace` gives the request's trace id, asked only where something was reported
 */
function reporting(kernel, facts, res, trace, work) {
	const report = kernel.reporter;
	if (typeof report !== 'function' || typeof res?.once !== 'function') {
		return work();
	}
	const held = [];
	// `work` runs synchronously: no other request reports while the collector stands in
	kernel.reporter = (kind, message, extra) => {
		held.push([kind, message, extra]);
	};
	try {
		return work();
	} finally {
		kernel.reporter = report;
		// a request nothing reported costs no listener
		if (held.length > 0) {
			deferred(report, held, res, trace(), fetchOf(facts.headers));
		}
	}
}

/**
 * Hands `held` to `report` once, at the first of `res` finish, `res` close (the visitor left first) and
 * REPORT_WAIT_MS: with the status only where the status line went out — an answer that never began has none, never
 * the default 200 — and the request's Fetch Metadata where it carried any. Never throws
 */
function deferred(report, held, res, traceId, fetch = {}) {
	let timer = null;
	let done = false;
	const send = () => {
		if (done) {
			return;
		}
		done = true;
		clearTimeout(timer);
		const status = res.headersSent === true ? Number(res.statusCode) : 0;
		const answered = Number.isInteger(status) && status >= 100 && status <= 599;
		// the request bag codesafe-client hoists into context.request
		const request = Object.keys(fetch).length > 0 ? {request: {headers: fetch}} : {};
		for (const [kind, message, extra] of held) {
			// called from an event: a sender's throw or rejection would be the process's
			try {
				Promise.resolve(report(kind, message, {...extra, ...(answered ? {status} : {}), traceId, ...request})).catch(() => {});
			} catch {
				// reporting is best-effort
			}
		}
	};
	try {
		// an answer that is done says its status now: a request settled after it (lookKept()) waits for nothing
		if (res.writableFinished === true || res.destroyed === true) {
			send();
			
			return;
		}
		res.once('finish', send);
		res.once('close', send);
		// unref()ed: a process that is done never waits for a report
		timer = setTimeout(send, REPORT_WAIT_MS);
		timer.unref?.();
	} catch {
		// a response that cannot be listened to: the reports go now
		send();
	}
}

/**
 * A host's answer to one question about a request, read once: a throw is no answer, `fallback`, and costs the request
 * none of its other reads (the adapters' own reads, each judged on what the others read). Nor is a promise an answer:
 * a look does not wait, and a rejection nobody takes would end the process, so it is taken here
 */
const asked = (read, fallback) => {
	try {
		const answer = read();
		if (typeof answer?.then !== 'function') {
			return answer;
		}
		Promise.resolve(answer).catch(() => {});
		
		return fallback;
	} catch {
		return fallback;
	}
};

/**
 * A framework's parsed fields written back as the urlencoded pairs they came from (Facts.flatten()'s `a[b]` names),
 * each name and value percent-encoded: every value of a name the framework took as repeated is a pair of its own
 */
const formPairs = (fields) => Facts.flatten(fields, '', (key, value) =>
	`${percent(key)}=${percent(typeof value === 'string' ? value : (value === true ? '1' : (value === false || value === null || value === undefined ? '' : String(value))))}&`);
	
/** a text percent-encoded as its UTF-8 bytes; a lone surrogate, which encodeURIComponent() refuses, as U+FFFD, as Buffer writes it */
const percent = (text) => {
	try {
		return encodeURIComponent(text);
	} catch {
		return Buffer.from(text, 'utf8').toString('hex').replace(/../g, '%$&');
	}
};

/**
 * The query and the urlencoded form a module's app reads, where one says how it parses them (a module's optional
 * parseInput(): WordPress's PHP, whose parse_str() reads `rest.route` as rest_route and keeps the last of a repeated
 * name): the query off the URI as sent (Facts.rawQuery()), the form off the body as sent — never as the framework
 * parsed them. A host that kept only the framework's fields has them read written back as pairs (formPairs()): the
 * app's names, every value of a repeated one. Null where no module says: the framework's own reading stands, which
 * keeps every value of a repeated name (repeatedQuery()).
 *
 * The query is parsed here, with `queryCut` naming the parameters past the pairs the module read, or true where it
 * threw. The body is
 * not: `form` (a urlencoded body) and `fields` (a body that names no media type, which WordPress's REST server
 * parses as a form on PUT, PATCH and DELETE — the PHP twin's formReader()) are readers Facts run once when a rule or
 * a module first reads the form (Facts' form, formFields()), with the bytes they may parse. A module that says its
 * cut (parseCut()) is handed the body whole: it reads the pairs that end within those bytes and keeps the rest to be
 * asked, so a parameter no pair there names is answered however large the form. For a module that says none, a body
 * past them is cut at its last whole pair, so no value is read in part, and its cut is true, as nothing says what
 * lies past. `method` is the request's as sent: PHP's own reader fills $_POST from a POST's form alone, and reads it
 * past a NUL, where every other input ends. Neither reader for multipart, which the framework's parser reads, nor
 * for any other type
 */
export const requestInput = (platforms, uri, contentType, parsed, raw, method = '') => {
	const module = platformsOf(platforms).find((one) => typeof one.parseInput === 'function');
	if (module === undefined) {
		return null;
	}
	// a module that says its cut is handed the body whole: it reads the pairs within the limit and keeps the rest to be asked
	const cuts = typeof module.parseCut === 'function';
	const parse = (bytes, whole = false, most = Infinity) => {
		const [fields, cut] = cuts ? module.parseCut(bytes, whole, most) : [module.parseInput(bytes), false];
		
		return [fields !== null && typeof fields === 'object' ? fields : {}, cut === true || (cut !== null && typeof cut === 'object') ? cut : false];
	};
	// a module that throws read nothing of a query that is there
	const [query, queryCut] = asked(() => parse(Facts.rawQuery(String(uri ?? '/'))), [{}, true]);
	// the body as sent — to a module that says no cut, no further than a byte past what is parsed of it; null where the host kept none
	const sent = (most) => {
		const limit = cuts ? Infinity : most;
		const body = asked(() => raw?.(), null);
		const bytes = bytesOf(body);
		if (bytes !== null) {
			return bytes.subarray(0, limit + 1).toString('latin1');
		}
		
		return typeof body === 'string' ? toBytes(body.slice(0, limit + 1)) : null;
	};
	const read = (bytes, limit, whole = false) => {
		if (cuts) {
			// of a body past the limit, the pairs that end before the limit's last byte: the pair it falls in is not read
			return parse(bytes, whole, bytes.length > limit ? limit - 1 : Infinity);
		}
		const cut = bytes.length > limit;
		// the pair the cap falls in goes whole: a value read in part would answer for one never sent
		const [fields] = parse(cut ? bytes.slice(0, Math.max(0, bytes.slice(0, limit).lastIndexOf('&'))) : bytes);
		
		return [fields, cut];
	};
	if (formType(contentType)) {
		if ([mediaType(contentType), trimmedType(contentType)].includes('multipart/form-data')) {
			return {query, queryCut};
		}
		
		// PHP's own reader fills $_POST from a POST's form alone, and reads it past a NUL, which ends every other input
		const whole = String(method ?? '').toUpperCase() === 'POST';
		const pairs = () => (parsed !== null && typeof parsed === 'object' ? formPairs(parsed) : '');
		
		return {query, queryCut, form: once((limit = RAW_CAP) => read(sent(limit) ?? pairs(), limit, whole))};
	}
	// a form's own type was taken above, in either reading of it (formType())
	if (namesType(contentType)) {
		return {query, queryCut};
	}
	
	// Facts read it once (formFields())
	return {query, queryCut, fields: (limit = RAW_CAP) => read(sent(limit) ?? '', limit)};
};

/**
 * The body reader (Facts.bodyReader()) of a form a module's reader parses (requestInput()'s `form`): its fields as a
 * rule reads a form's, read when a body rule asks, and cut where the form was — the PHP twin's body() of a form it
 * parsed itself
 */
const formBody = (contentType, form, raw) => (limit = RAW_CAP) => {
	const [fields, cut] = form(limit);
	// pairs the module kept unread are the form's too, read as text where a rule asks for the whole body: every field
	// then, whatever its size, as the PHP twin reads $_POST
	if (typeof cut?.text === 'function') {
		return [toBytes(Facts.flatten(fields)) + cut.text(), false];
	}
	const [body, capped] = Facts.bodyReader(contentType, fields, raw)(limit);
	
	return [body, capped || cut !== false];
};

/** a body a host kept as sent: its text, or its bytes (bytesOf()); null for anything a framework parsed */
const keptBody = (body) => (typeof body === 'string' ? body : bytesOf(body));

/**
 * A query as the kernel reads it where neither the framework nor a module parsed one (connect, plain node:http):
 * every value of a repeated name, a list of them, as node's querystring gives them; URLSearchParams never throws
 */
const repeatedQuery = (raw) => {
	const query = {};
	for (const [name, value] of new URLSearchParams(raw)) {
		// defined, not assigned: `__proto__` is a name like any other
		Object.defineProperty(query, name, {value: Object.hasOwn(query, name) ? [query[name], value].flat() : value, enumerable: true, writable: true, configurable: true});
	}
	
	return query;
};

/**
 * The address a host's `ip` reading gives: one that throws, or answers no address (Facts.address(): a header's
 * `unknown`, a list, a port), is the socket's peer — never '', which a rate rule keyed by ip would skip
 */
const addressOr = (read, socket) => {
	const answer = asked(read, socket);
	
	return Facts.address(answer) === '' ? socket : answer;
};

/**
 * Whether a request sent a body (a Content-Length past 0, or chunked) and the host handed the kernel none of it
 * (`handed` false): the shield runs before the body parser, so no body or json: rule reads it, as none did before. The
 * kernel is told (Kernel's hostSaid()) where the body is JSON or a urlencoded form, which a host's parser takes in front
 * of its routes: another type, which a route may parse itself, says nothing of the host
 */
const unhanded = (kernel, headers, handed) => {
	try {
		const length = Number(headers?.['content-length'] ?? 0);
		const sent = (Number.isFinite(length) && length > 0) || asciiLower(String(headers?.['transfer-encoding'] ?? '')).includes('chunked');
		const type = String(headers?.['content-type'] ?? '');
		if (sent && handed === false && (jsonType(type, kernel?.platforms ?? []) || mediaType(type) === 'application/x-www-form-urlencoded')) {
			kernel?.hostSaid?.(Kernel.HOST_BODY_NOT_HANDED);
		}
	} catch {
		// telling the host never decides a request
	}
};

/**
 * The verdict an adapter acts on: the host's switches read first — a consent that throws is no consent, and the
 * request is served as if the Shield were not there — then the request's facts built (`build`), then judged
 * (handled()). A throw while building them is a request the kernel could not read: refused where a blocking rule may
 * hold (Kernel's unreadable()); a throw while judging is the kernel's own, served as the judge serves one (a pass).
 * `seen` takes the facts and the consent the request was judged by. Without `settles` the request is judged and
 * nothing is counted or reported: the first look of a request judged twice, which lookKept() settles
 */
function verdictOf(kernel, consent, host, build, res, traceparent, seen = null, settles = true) {
	let decided;
	try {
		decided = typeof consent === 'function' ? consent(host) : consent;
	} catch {
		return null;
	}
	let facts;
	try {
		facts = build();
	} catch {
		return kernel?.unreadable?.(decided) ?? null;
	}
	if (seen !== null) {
		// what the adapter hands the decoy's path by, on the way out (baited())
		seen.facts = facts;
		seen.consent = decided;
	}
	try {
		return settles ? handled(kernel, facts, decided, res, traceparent) : kernel.judge(facts, decided);
	} catch {
		// fail open: served as if the shield were not there
		return null;
	}
}

/**
 * The decoy's path set as a header of the answer (`set`) where one is handed at `status` (Kernel's bait()): only for a
 * request the adapter read (`seen`), where the host says who is signed in (`told`) and the answer's head has not gone
 * out (`sent`). Never throws, also beside a kernel that hands none: the answer goes out as the app made it
 */
function baited(kernel, seen, told, folder, status, sent, set) {
	try {
		if (told === false || sent || seen.facts === undefined) {
			return;
		}
		const bait = kernel.bait(seen.facts, seen.consent, status);
		if (bait !== null) {
			set(Kernel.HEADER_BAIT, String(folder ?? '') + bait);
		}
	} catch {
		// the answer goes out as the app made it
	}
}

/** the armed request the running code serves (watched()): what the fetch witness and the app's own witnesses speak to */
const serving = new AsyncLocalStorage();
let listening = false;

/**
 * The armed request the calling code serves, for the witnesses only the app has: a statement it sends
 * (`armedNow()?.statement(sql)`), a URL it asks for by a client the runtime does not announce (fetched()), a change
 * of its users or its sign-up (user()). null while nothing is armed
 */
export const armedNow = () => armedOf();

/** the Armed of the request the running code serves: the store itself, or the one a request judged twice keeps in its slot (shieldAgain()) */
const armedOf = () => {
	const store = serving.getStore();
	
	return store instanceof Armed ? store : store?.armed ?? null;
};

/** the outgoing requests an armed request made for a host it named, until the runtime says they went out (listen()) */
const calls = new WeakMap();

/**
 * The fetch witness and the inside one: the runtime's own channels for an outgoing request, node:http's and fetch's,
 * listened to from the first armed request that names a host. The fetch witness hears a request as it is made, the
 * inside one once it went out: an answer came, one that is no HTTP did, or fetch sent it on a connection. A request
 * made while no armed request is served tells nothing
 */
const listen = () => {
	if (listening) {
		return;
	}
	listening = true;
	const told = (request, url) => {
		try {
			const armed = armedOf();
			const named = armed === null ? '' : url();
			// kept by the request itself: the runtime's later word comes outside the code that made it
			if (armed !== null && armed.fetched(named) === true && request !== null && typeof request === 'object') {
				calls.set(request, {armed, url: named});
			}
		} catch {
			// a witness never breaks a fetch
		}
	};
	const out = (request) => {
		try {
			const call = request !== null && typeof request === 'object' ? calls.get(request) : undefined;
			if (call !== undefined) {
				calls.delete(request);
				call.armed.reached?.(call.url);
			}
		} catch {
			// a witness never breaks a fetch
		}
	};
	try {
		diagnostics.channel('http.client.request.start').subscribe(({request} = {}) => {
			const host = String(request?.host ?? '');
			// an IPv6 address is handed bare
			told(request, () => `${request?.protocol ?? 'http:'}//${host.includes(':') && host[0] !== '[' ? `[${host}]` : host}`);
		});
		diagnostics.channel('http.client.response.finish').subscribe(({request} = {}) => out(request));
		// an answer the parser refused is one a service that speaks no HTTP gave: the call reached it
		diagnostics.channel('http.client.request.error').subscribe(({request, error} = {}) => {
			if (String(error?.code ?? '').startsWith('HPE_')) {
				out(request);
			}
		});
		diagnostics.channel('undici:request:create').subscribe(({request} = {}) => {
			told(request, () => String(request?.origin ?? ''));
		});
		diagnostics.channel('undici:client:sendHeaders').subscribe(({request} = {}) => out(request));
	} catch {
		// a runtime without the channels: the witnesses stay silent
	}
};

/** the answers whose writer an armed request hears (hearing()) */
const heard = new WeakSet();

/**
 * What the runtime does for an armed request's witnesses, set up for what the request wants now: the fetch witness
 * (listen()), and the answer's writer where the content witness can speak, which hears each piece and hands it on as
 * it came. Called again for a request a second look found more marks in (Armed's join()): what is set up stays
 */
function hearing(armed, res) {
	if (armed.wants(Armed.FETCH)) {
		listen();
	}
	const hears = armed.wants(Armed.CONTENT) && typeof res.write === 'function' && typeof res.end === 'function';
	if (hears === false || heard.has(res)) {
		return;
	}
	heard.add(res);
	const {write, end} = res;
	const hear = (piece) => {
		try {
			if (typeof piece === 'string' || piece instanceof Uint8Array) {
				armed.heard(piece);
			}
		} catch {
			// a witness never breaks the answer
		}
	};
	res.write = function(piece, ...rest) {
		hear(piece);
		
		return write.call(this, piece, ...rest);
	};
	res.end = function(piece, ...rest) {
		hear(piece);
		
		return end.call(this, piece, ...rest);
	};
}

/**
 * The witnesses of a request the kernel armed, on a response that says when it is done: the answer's writer, where
 * the content witness can speak, hears each piece and hands it on as it came; when the answer is finished, or the
 * visitor left, the time is read and what the witnesses saw is reported once (Kernel's landed()), with the status
 * the site answered. A witness that speaks after that is reported too, for a while (Armed's later()), and so is
 * every witness of a request armed when its answer was done or its visitor gone. Never throws
 */
function witnessed(kernel, armed, facts, res) {
	hearing(armed, res);
	let done = false;
	const tell = (first) => {
		const report = kernel.reporter;
		try {
			if (first && heard.has(res)) {
				// an answer that names no type is read as a page
				armed.answered(/html/i.test(String(res.getHeader?.('content-type') ?? 'html')));
			}
			if (first) {
				armed.took();
			}
			if (armed.spoke() === false || typeof report !== 'function') {
				return;
			}
			const status = res.headersSent === true ? Number(res.statusCode) : 0;
			const answered = Number.isInteger(status) && status >= 100 && status <= 599;
			const traceId = traceOf(facts.headers?.traceparent);
			// landed() reports synchronously: no other request reports while this sender stands in
			kernel.reporter = (kind, message, extra) => {
				const more = {...extra, ...(answered ? {status} : {}), ...(traceId ? {traceId} : {})};
				Promise.resolve(report(kind, message, more)).catch(() => {});
			};
			kernel.landed(armed, facts);
		} catch {
			// reporting is best-effort
		} finally {
			kernel.reporter = report;
		}
	};
	const close = () => {
		if (done) {
			return;
		}
		done = true;
		tell(true);
		try {
			armed.later?.(() => tell(false));
		} catch {
			// a kernel without late reports: the one report stands
		}
	};
	// armed after the answer's end, as a second look arms a request whose caller left: no event comes to wait for
	if (res.writableFinished === true || res.destroyed === true) {
		close();
		
		return;
	}
	res.once('finish', close);
	res.once('close', close);
}

/**
 * The rest of the chain (`run`) for a request the adapter judged and did not refuse, watched where the kernel arms
 * it (Kernel's arm()): only a request the adapter read, of a host that says who is signed in (`told`), on a response
 * that says when it is done. An armed request's chain runs with its Armed as the serving one (armedNow()); any other
 * runs as it would without the Shield. Where the kernel holds the request and asks (Kernel's hold()), the chain
 * waits for the answer and `refuse` ends the request on a refusal. What `run` returns; a throw of the watch's own
 * serves the request unwatched. A request judged twice runs in its `slot`, armed or not: its second look arms it
 * there (shieldAgain())
 */
function watched(kernel, seen, verdict, told, res, run, refuse, fail = null, slot = null) {
	let armed = null;
	let asking = null;
	try {
		const judged = told && seen.facts !== undefined && verdict !== null && verdict !== undefined;
		const able = typeof kernel?.arm === 'function' && typeof res?.once === 'function';
		armed = judged && able ? kernel.arm(seen.facts, seen.consent, verdict) : null;
		asking = armed !== null && typeof kernel.hold === 'function' ? kernel.hold(armed, seen.facts, seen.consent) : null;
	} catch {
		armed = null;
		asking = null;
	}
	const go = () => {
		let watching = armed;
		try {
			if (watching !== null) {
				witnessed(kernel, watching, seen.facts, res);
			}
		} catch {
			watching = null;
		}
		if (slot !== null) {
			slot.armed = watching;
			// held here: the second look holds it again only for what it reads beyond this one (shieldAgain())
			slot.held = watching !== null;
			
			return serving.run(slot, run);
		}
		
		return watching === null ? run() : serving.run(watching, run);
	};
	// a question was put: the chain waits for its answer, and only a refusal ends the request here
	if (asking !== null && typeof asking.then === 'function') {
		const settled = asking.then((refusal) => (refusal?.isBlock?.() === true ? refuse(refusal) : go()), () => go());
		
		// a chain that throws after the wait has no caller left to throw to: the host's own error path takes it
		return typeof fail === 'function' ? settled.catch(fail) : settled;
	}
	
	return go();
}

/**
 * The caller as Facts take one: what the app told a second look (`told`: authed, user and session as values, can and
 * nonce as the kernel asks them) where it said so, else the adapter's own options (`own`, each a function of the
 * host's request). For an adapter that judges a request twice (`later`) also whether either says who is signed in: a
 * first look without `authed` holds what depends on the caller for the second, unless the host says that the request
 * carries nothing a caller could be signed in by (`credential` answering false): such a request has no signed-in
 * caller, and each look that is told no caller judges it as a visitor's
 */
const toldCaller = (host, own, told, later) => {
	const says = typeof told?.authed === 'boolean';
	const tells = says || typeof own.authed === 'function';
	// only false says it: no answer, any other value and a throw leave the caller unknown
	const bare = later && tells === false && typeof own.credential === 'function' && asked(() => own.credential(host), null) === false;
	
	return {
		can: typeof told?.can === 'function' ? told.can : (own.can ? (capability) => own.can(host, capability) : null),
		nonce: typeof told?.nonce === 'function' ? told.nonce : (own.nonce ? (action, value) => own.nonce(host, action, value) : null),
		authed: says ? told.authed : (own.authed ? asked(() => own.authed(host), false) === true : false),
		...(later ? {callerKnown: tells || bare} : {}),
		// whether the session cookie signed the caller in, not a token: only such a caller confirms a step back (Kernel's stepBack()); no
		// browser session is named (who), so a request handed here keeps no offer
		session: typeof told?.session === 'boolean' ? told.session : (own.session ? asked(() => own.session(host), null) === true : null),
		// Facts decides what is a user
		user: told?.user !== undefined && told?.user !== null ? told.user : (own.user ? asked(() => own.user(host), '') : ''),
		// only a boolean says it (Facts' staff)
		staff: typeof told?.staff === 'boolean' ? told.staff : (own.staff ? asked(() => own.staff(host), null) : null),
	};
};

/** what a request's first look left for its second (shieldAgain()), by the Node request it came in */
const looks = new WeakMap();

/** how many requests of a kernel wait for their second look (lookKept()), by the kernel */
const waits = new WeakMap();

/**
 * What a second look's verdict holds beyond `first`: the rules it matched, each with its outcome, that `first` did
 * not — for a request whose first verdict was counted and reported before the second look came. Null where it holds
 * nothing more
 */
const beyond = (first, second) => {
	const key = (one) => `${one.rule?.id}:${one.outcome}`;
	const had = new Set([first, ...first.also].map(key));
	const more = [second, ...second.also].filter((one) => one.isPass() === false && one.rule !== null && had.has(key(one)) === false);
	
	return more.length === 0 ? null : more[0].with(more.slice(1), second.rated);
};

/**
 * A request judged twice (`later` on koaShield() and expressShield()), after its first look: what the second needs —
 * the kernel, the first verdict, `build` for the request's facts as the app has them then, `refuse` for a refusal —
 * and the one settling of the request (Kernel's settle()), by the verdict that stands: this look's where it refuses,
 * the second look's where one comes, else this look's once the answer is done. A caller who leaves ends no chain: a
 * request whose caller left before the app began its answer waits for its second look, LOOK_WAIT_MS at most,
 * LOOKS_WAITING_MAX requests of a kernel at a time, and until its chain is done where the adapter can tell (`over`).
 * A second look that comes after this look's verdict was settled judges all the same (`again`), and what its verdict
 * holds beyond this one is counted and reported (`add`). `slot` is what the request's chain runs in (watched()).
 * Null for a request the adapter could not read or judge
 */
function lookKept(kernel, req, res, seen, first, build, refuse, traceparent) {
	if (seen.facts === undefined || first === null || first === undefined) {
		return null;
	}
	let trace = null;
	// the timer of a request that waits for its second look
	let wait = null;
	// whether the request's chain is done
	let done = false;
	// `work` with what it reports sent as this request's, under its one trace id
	const said = (facts, work) => {
		try {
			trace ??= traceOf(traceparent) ?? randomBytes(16).toString('hex');
			reporting(kernel, facts, res, () => trace, work);
		} catch {
			// counting and reporting are best-effort
		}
	};
	const look = {
		kernel, res, seen, first, build, refuse,
		slot: {armed: null, held: false},
		settled: false,
		// whether the second look came: it judges a request once, whatever became of the answer
		again: false,
		settle: (verdict, facts) => {
			if (look.settled) {
				return;
			}
			look.settled = true;
			if (wait !== null) {
				clearTimeout(wait);
				waits.set(kernel, waits.get(kernel) - 1);
			}
			said(facts, () => kernel.settle(verdict, facts, seen.consent));
		},
		add: (verdict, facts) => said(facts, () => {
			const more = beyond(first, verdict);
			if (more !== null) {
				kernel.count(more);
				kernel.report(more, facts);
			}
		}),
		over: () => {
			done = true;
			if (wait !== null) {
				look.settle(first, seen.facts);
			}
		},
	};
	// a refusal is settled now, and no second look follows one
	if (first.isBlock()) {
		look.settle(first, seen.facts);
		
		return look;
	}
	const end = () => look.settle(first, seen.facts);
	// the caller left, and the chain it started still runs: the request waits for the second look that chain may ask
	// for. One the app began to answer, or whose chain is done, has none to come
	const left = () => {
		const waiting = waits.get(kernel) ?? 0;
		if (look.settled || done || res.headersSent === true || waiting >= LOOKS_WAITING_MAX) {
			end();
			
			return;
		}
		wait = setTimeout(end, LOOK_WAIT_MS);
		waits.set(kernel, waiting + 1);
		// a request that waits keeps no process alive
		wait.unref?.();
	};
	try {
		looks.set(req, look);
		res.once('finish', end);
		res.once('close', left);
	} catch {
		// a request or a response that keeps nothing: no second look finds it
		end();
	}
	
	return look;
}

/**
 * A request's second look, for a host whose Shield judges twice (`later` on koaShield() or expressShield()): the app
 * calls it where it knows who the caller is and has the body parsed — its guard, a route, the resolver of a GraphQL
 * operation. `host` is Koa's ctx or Express's req; `told` what the app knows now: `authed` (true or false; left out,
 * the first look's answer stands), `user`, `session`, `staff` (true or false: whether the signed-in user is one of
 * the people who run the app), and `can` and `nonce` as the kernel asks them
 * ((capability) => boolean|null, (action, value) => boolean|null). The request is read again as the app has it now,
 * judged again (Kernel's rejudge(): a rate rule counts it once), settled, and armed for the witnesses where the
 * kernel arms it; a request held for a question waits for its answer. One the first look held already is held
 * again only where this look armed it with a mark or a rule the first had not read.
 *
 * Without `run`: true where the request was refused — the answer is written, 403 or 429, and the app ends the
 * request — else false; a promise of either where a question was put. With `run`, the rest of the chain: what it
 * returns, undefined after a refusal. The look judges whatever became of the answer: a request whose caller left, or
 * whose answer is done, is judged as any other, and a refusal ends it though nothing can be written. A request the
 * first look did not keep, a second call and a look that throws change nothing: fails open
 */
export function shieldAgain(host, told = {}, run = null) {
	const serve = () => (typeof run === 'function' ? run() : false);
	let look = null;
	try {
		look = looks.get(host?.req ?? host) ?? null;
	} catch {
		look = null;
	}
	// asked of the look, not of the answer: a caller who left, or an answer that is done, ends no chain
	if (look === null || look.again) {
		return serve();
	}
	look.again = true;
	const {kernel, seen, res, slot} = look;
	let verdict;
	let facts;
	try {
		facts = look.build(told !== null && typeof told === 'object' ? told : {});
		// an app that says who its staff is: the pull names it from now on
		if (typeof told?.staff === 'boolean') {
			kernel.staffTold?.(true);
		}
		verdict = kernel.rejudge(look.first, facts, seen.consent);
	} catch {
		// the first look's verdict stands, settled once the answer is done
		return serve();
	}
	if (look.settled) {
		// the first verdict was counted and reported before this look came: what this one holds beyond it is told too
		look.add(verdict, facts);
	} else {
		look.settle(verdict, facts);
	}
	// the decoy and the witnesses read the request as the app told it
	seen.facts = facts;
	const refusedBy = (refusal) => {
		if (refusal?.isBlock?.() !== true) {
			return false;
		}
		try {
			look.refuse(refusal);
		} catch {
			// an answer whose head went out takes no refusal: the request ends here all the same
		}
		
		return true;
	};
	if (refusedBy(verdict)) {
		return typeof run === 'function' ? undefined : true;
	}
	let asking = null;
	try {
		const armed = typeof kernel.arm === 'function' && typeof res?.once === 'function' ? kernel.arm(facts, seen.consent, verdict) : null;
		// whether this look armed the request with a mark or a rule the first had not read
		let grown = false;
		if (slot.armed === null && armed !== null) {
			witnessed(kernel, armed, facts, res);
			slot.armed = armed;
		} else if (slot.armed !== null && armed !== null) {
			// armed at the first look, which knew the caller: what the body carries joins it
			grown = slot.armed.join(armed) === true;
			hearing(slot.armed, res);
		} else if (slot.armed !== null) {
			// told now that a caller the site trusts sent it: signed in, and no member
			slot.armed.disarm();
			slot.armed = null;
		}
		// held once where the first look read all of it; again for what the body adds, or a harmless mark in the URL
		// would take the one question and leave the body unasked
		if (slot.armed !== null && (slot.held === false || grown) && typeof kernel.hold === 'function') {
			slot.held = true;
			asking = kernel.hold(slot.armed, facts, seen.consent);
		}
	} catch {
		asking = null;
	}
	// a question was put: the app waits for its answer, and only a refusal ends the request here
	if (asking !== null && typeof asking.then === 'function') {
		const settled = asking.then(refusedBy, () => false);
		
		return typeof run === 'function' ? settled.then((refused) => (refused ? undefined : run())) : settled;
	}
	
	return serve();
}

/** what a late middleware tells a second look: its options, each a function of the host's request, asked now */
const toldBy = (host, {authed = null, session = null, user = null, can = null, nonce = null, staff = null} = {}) => ({
	...(typeof authed === 'function' ? {authed: asked(() => authed(host), false) === true} : {}),
	...(typeof staff === 'function' ? {staff: asked(() => staff(host), null)} : {}),
	...(typeof session === 'function' ? {session: asked(() => session(host), null) === true} : {}),
	...(typeof user === 'function' ? {user: asked(() => user(host), '')} : {}),
	...(typeof can === 'function' ? {can: (capability) => can(host, capability)} : {}),
	...(typeof nonce === 'function' ? {nonce: (action, value) => nonce(host, action, value)} : {}),
});

/**
 * shieldAgain() as a Koa middleware, mounted where the app knows the caller and has parsed the body — after its
 * session or token middleware and its body parser, on a router or on the app: `authed`, `session`, `user`, `staff`,
 * `can` and `nonce` as koaShield() takes them, asked of the request now. The rest of the chain runs unless the look
 * refuses
 */
export function koaShieldLater(options = {}) {
	return (ctx, next) => shieldAgain(ctx, toldBy(ctx, options ?? {}), next);
}

/** the same for Express and connect, as (req, res, next), the options as expressShield() takes them */
export function expressShieldLater(options = {}) {
	return (req, res, next) => {
		const settled = shieldAgain(req, toldBy(req, options ?? {}), () => next?.());
		if (typeof settled?.then === 'function') {
			// a chain that throws after a question's wait has no caller left: the host's own error path takes it
			settled.catch((error) => next?.(error));
		}
	};
}

/**
 * Koa: `ip` defaults to the socket's address; `caseless` says the app routes a path without case (koa-router's
 * default, `sensitive: false`), so a vpatch's `path` conditions read it without case whatever their `ci`. With
 * `later` the request is judged twice: here as it came — what needs no caller is refused, what depends on one is
 * held where no `authed` is given — and again where the app calls shieldAgain() or mounts koaShieldLater(), which
 * settles it; a request no second look comes for is settled by this one once its answer is done. `credential`, a
 * function of ctx read only with `later` and without `authed`, says whether the request carries anything a caller
 * could be signed in by — a session cookie, an Authorization header, a token in the query — before the app has
 * checked it: a request it answers false for has no signed-in caller, so this look judges it as a visitor's and
 * refuses what a visitor is refused, a listed address included, though no second look comes (a route that answers
 * 401 asks for none); any other answer, and a throw, leave the caller to the second look. It must answer true for
 * every way a caller of this app can be signed in: a request it wrongly calls bare is refused where a visitor's is.
 * The pull names whether it was given (Kernel's callerTold()), so codesafe says what a listed address meets here.
 * `roles` names the roles that carry an administrator's rights in this app, and `staff`, a function of ctx, says
 * whether the signed-in user is one of the people who run it (Facts' roles and staff): with `staff` the pull names it
 * (Kernel's staffTold())
 */
export function koaShield(kernel, {consent, authed = null, session = null, user = null, ip = null, can = null, nonce = null, options = {},
	caseless = true, folder = '', later = false, roles = null, staff = null, credential = null} = {}) {
	// the pull says whether this host tells who is signed in: without `authed` codesafe serves the threat addresses to count only;
	// a host that judges a request twice tells it at the second look, and says whether it was given
	// `credential`, which is read only there
	const tells = later === true || typeof authed === 'function';
	kernel?.callerTold?.(tells, later === true && typeof authed !== 'function', typeof credential === 'function');
	if (typeof staff === 'function') {
		kernel?.staffTold?.(true);
	}
	// read once: every request is handed the same list
	const named = Facts.rolesOf(roles);
	
	return async (ctx, next) => {
		const seen = {};
		// the request as the kernel reads it: as it came, and again with what the app told a second look (shieldAgain())
		const build = (told = null) => {
			const request = ctx.request ?? {};
			const contentType = asked(() => ctx.get?.('content-type') ?? '', '');
			const files = request.files ?? ctx.request?.files;
			const unparsed = request.body?.[Symbol.for('unparsedBody')];
			// a body sent and none handed: the shield before koa-body or koa-bodyparser
			// a first look that a second follows waits for the body with it
			if (later !== true || told !== null) {
				unhanded(kernel, request.headers ?? ctx.req?.headers ?? {}, request.body !== undefined || request.rawBody !== undefined);
			}
			// the body as sent: koa-body's unparsed one, a text or raw body it left as it came, or koa-bodyparser's rawBody
			const raw = () => unparsed ?? keptBody(request.body) ?? keptBody(request.rawBody);
			// the query and the form as the app reads them, where a module says it parses them its own way
			const input = requestInput(kernel.platforms, ctx.originalUrl ?? ctx.url, contentType, request.body ?? null, raw, ctx.method);
			const parsed = request.body ?? null;
			const bags = requestBags(contentType, parsed, null, asked(() => ctx.get?.('cookie') ?? '', ''), files, kernel.platforms);
			const kept = unparsed !== undefined ? () => unparsed : null;
			const socket = ctx.req?.socket?.remoteAddress ?? '';
			
			return new Facts({
				method: ctx.method,
				uri: ctx.originalUrl ?? ctx.url,
				query: input?.query ?? asked(() => ctx.query ?? request.query ?? {}, {}),
				queryCut: input?.queryCut ?? false,
				headers: request.headers ?? ctx.req?.headers ?? {},
				...bags,
				// a module's form is parsed when first read, never for a request no rule reads it of
				...(input?.form ? {form: input.form} : {}),
				fields: input?.fields ?? null,
				// the uploads' contents, read once a file-content condition asks
				...uploadReading(files),
				// read in the words the kernel kept its rules in, with what its modules read of the host
				platforms: kernel.platforms,
				options,
				caseless: caseless !== false,
				ua: asked(() => ctx.get?.('user-agent') ?? '', ''),
				// a host's own reading that throws or names no address: the socket's address
				ip: ip ? addressOr(() => ip(ctx), socket) : socket,
				...toldCaller(ctx, {authed, session, user, can, nonce, staff, credential}, told, later === true),
				roles: named,
				// the raw body: koa-body keeps it under this symbol with includeUnparsed
				body: input?.form ? formBody(contentType, input.form, kept) : Facts.bodyReader(contentType, parsed, kept),
				// the body as sent, which a module parses as its app does (WordPress's XML-RPC server)
				raw,
			});
		};
		const traceparent = asked(() => ctx.get?.('traceparent'), '');
		const verdict = verdictOf(kernel, consent, ctx, build, ctx.res, traceparent, seen, later !== true);
		let refused = false;
		const refuse = (refusal) => {
			refused = true;
			ctx.status = refusal.status();
			ctx.set('X-Shield-Rule', String(refusal.rule?.id ?? 0));
			ctx.set('Cache-Control', 'no-store');
			if (refusal.status() === 429) {
				ctx.set('Retry-After', String(Math.max(1, refusal.retryAfter)));
			}
			ctx.type = 'text/plain';
			ctx.body = refusal.status() === 429 ? 'Too Many Requests\n' : 'Forbidden\n';
		};
		// judged twice: this look settles what it refuses, the second look or the answer's end the rest
		const look = later === true ? lookKept(kernel, ctx.req, ctx.res, seen, verdict, build, refuse, traceparent) : null;
		if (verdict?.isBlock()) {
			refuse(verdict);
			
			return;
		}
		try {
			await watched(kernel, seen, verdict, tells, ctx.res, next, refuse, null, look?.slot ?? null);
		} finally {
			// the chain is done: a request whose caller left has no second look to wait for
			look?.over();
		}
		// a refusal carries no decoy
		if (refused) {
			return;
		}
		// koa writes the answer after the whole chain: its status is known here
		const set = (name, value) => ctx.set(name, value);
		baited(kernel, seen, tells, folder, ctx.status, ctx.headerSent === true, set);
	};
}

/**
 * A node:http request as the kernel reads it: Express's, connect's and a plain server's, or what a socket's message
 * stands for (socketShield()). `own` holds the adapter's options (its reading of the address, who the caller is, the
 * administrators' roles as `named`), `told` what the app said at a second look, `later` whether it is judged twice
 */
const nodeFacts = (kernel, req, own, told, later) => {
	const files = req.files ?? (req.file ? {[req.file.fieldname ?? 'file']: req.file} : {});
	const contentType = req.headers?.['content-type'] ?? '';
	// the body as sent: a rawBody the host kept, or a text or raw body express.text() and express.raw() left as it came
	const raw = () => keptBody(req.rawBody) ?? keptBody(req.body);
	// the query and the form as the app reads them, where a module says it parses them its own way
	const input = requestInput(kernel.platforms, req.originalUrl ?? req.url, contentType, req.body ?? null, raw, req.method);
	const parsed = req.body ?? null;
	const bags = requestBags(contentType, parsed, req.cookies ?? null, req.headers?.cookie ?? '', files, kernel.platforms);
	const kept = req.rawBody ? () => req.rawBody : null;
	const socket = req.socket?.remoteAddress ?? '';
	
	return new Facts({
		method: req.method,
		uri: req.originalUrl ?? req.url,
		// Express parses the query itself; connect and plain node:http have none, so the URI's, every value of a repeated name
		// kept; no authority holds a `?`, so an absolute-form target's query is read as an origin form's
		query: input?.query ?? req.query ?? repeatedQuery(Facts.rawQuery(String(req.url ?? '/'))),
		queryCut: input?.queryCut ?? false,
		headers: req.headers ?? {},
		...bags,
		// a module's form is parsed when first read, never for a request no rule reads it of
		...(input?.form ? {form: input.form} : {}),
		fields: input?.fields ?? null,
		// the uploads' contents, read once a file-content condition asks
		...uploadReading(files),
		// read in the words the kernel kept its rules in, with what its modules read of the host
		platforms: kernel.platforms,
		options: own.options ?? {},
		caseless: own.caseless !== false,
		ua: req.headers?.['user-agent'] ?? '',
		// a host's own reading that throws or names no address: the socket's address
		ip: own.ip ? addressOr(() => own.ip(req), socket) : socket,
		...toldCaller(req, own, told, later),
		roles: own.named,
		body: input?.form ? formBody(contentType, input.form, kept) : Facts.bodyReader(contentType, parsed, kept),
		// the body as sent, which a module parses as its app does (WordPress's XML-RPC server)
		raw,
	});
};

/**
 * Express / connect / node:http: the same, as (req, res, next), `options` included. `ip` defaults to the socket's
 * address, as koaShield's: req.ip honours Express's trust proxy, under which it is the left-most X-Forwarded-For a
 * visitor writes — a host behind a proxy hands its own reading. Without Express's parsed query (connect, plain
 * node:http) the query is the URI's own, read as the kernel reads the URI (Facts.rawQuery() of its origin form), so an
 * absolute-form target is read as any other. `caseless` as koaShield's: Express's default routing (`caseSensitive`
 * off). A request's reports wait for `res` to finish, as koaShield's wait for ctx.res. `later` as koaShield's, the
 * second look by shieldAgain() or expressShieldLater(), and `credential` as koaShield's, a function of req
 */
export function expressShield(kernel, {consent, authed = null, session = null, user = null, ip = null, can = null, nonce = null, options = {},
	caseless = true, folder = '', later = false, roles = null, staff = null, credential = null} = {}) {
	// the pull says whether this host tells who is signed in: without `authed` codesafe serves the threat addresses to count only;
	// a host that judges a request twice tells it at the second look, and says whether it was given
	// `credential`, which is read only there
	const tells = later === true || typeof authed === 'function';
	kernel?.callerTold?.(tells, later === true && typeof authed !== 'function', typeof credential === 'function');
	if (typeof staff === 'function') {
		kernel?.staffTold?.(true);
	}
	// read once: every request is handed the same list
	const own = {authed, session, user, ip, can, nonce, staff, credential, options, caseless, named: Facts.rolesOf(roles)};
	
	return (req, res, next) => {
		const seen = {};
		// the request as the kernel reads it: as it came, and again with what the app told a second look (shieldAgain())
		const build = (told = null) => {
			// a body sent and none handed: the shield before express.json() and express.urlencoded()
			// a first look that a second follows waits for the body with it
			if (later !== true || told !== null) {
				unhanded(kernel, req.headers ?? {}, req.body !== undefined || req.rawBody !== undefined);
			}
			return nodeFacts(kernel, req, own, told, later === true);
		};
		const traceparent = asked(() => req.headers?.traceparent, '');
		const verdict = verdictOf(kernel, consent, req, build, res, traceparent, seen, later !== true);
		let refused = false;
		const refuse = (refusal) => {
			// before the head is written: a refusal carries no decoy
			refused = true;
			const limited = refusal.status() === 429;
			res.statusCode = refusal.status();
			res.setHeader('X-Shield-Rule', String(refusal.rule?.id ?? 0));
			res.setHeader('Cache-Control', 'no-store');
			res.setHeader('Content-Type', 'text/plain; charset=utf-8');
			if (limited) {
				res.setHeader('Retry-After', String(Math.max(1, refusal.retryAfter)));
			}
			res.end(limited ? 'Too Many Requests\n' : 'Forbidden\n');
		};
		// judged twice: this look settles what it refuses, the second look or the answer's end the rest
		const look = later === true ? lookKept(kernel, req, res, seen, verdict, build, refuse, traceparent) : null;
		if (verdict?.isBlock()) {
			refuse(verdict);
			
			return;
		}
		const writeHead = res?.writeHead;
		if (tells && seen.facts !== undefined && typeof writeHead === 'function') {
			let asked = false;
			// the answer's status is known when its head is written, the one moment a header can still follow it: the
			// response's own writeHead runs with what it was given, after the decoy's header is set
			res.writeHead = function(...given) {
				if (asked === false && refused === false) {
					asked = true;
					const status = Number.isInteger(given[0]) ? given[0] : res.statusCode;
					const set = (name, value) => res.setHeader(name, value);
					baited(kernel, seen, true, folder, status, res.headersSent === true, set);
				}
				
				return writeHead.apply(this, given);
			};
		}
		watched(kernel, seen, verdict, tells, res, () => next?.(), refuse, (error) => next?.(error), look?.slot ?? null);
	};
}

/** the bytes of a refused upgrade: no response object stands behind one, so the answer is written as it goes over the wire */
const refusedUpgrade = (refusal) => {
	const limited = refusal.status() === 429;
	const said = limited ? 'Too Many Requests' : 'Forbidden';
	const head = [
		`HTTP/1.1 ${limited ? 429 : 403} ${said}`,
		'Connection: close',
		'Content-Type: text/plain; charset=utf-8',
		`Content-Length: ${said.length + 1}`,
		'Cache-Control: no-store',
		`X-Shield-Rule: ${Number(refusal.rule?.id ?? 0)}`,
		...(limited ? [`Retry-After: ${Math.max(1, Number(refusal.retryAfter) || 1)}`] : []),
	];
	
	return `${head.join('\r\n')}\r\n\r\n${said}\n`;
};

/** how often open connections are held against the kernel's rules, and how many are judged in one turn */
export const SOCKET_CHECK_MS = 5000;
const SOCKET_SLICE = 100;

/** what a socket's reports read of an answer (reporting()): done, so they go at once; a status of 0 is none */
const socketAnswer = (status) => ({statusCode: status, headersSent: true, writableFinished: true, once() {}});

/** the headers of a message's request: the upgrade's, without what belongs to the handshake alone, as JSON is sent */
const messageHeaders = (headers) => {
	const kept = Object.entries(headers ?? {})
		.filter(([name]) => name !== 'upgrade' && name !== 'connection' && name.startsWith('sec-websocket-') === false);
	
	return {...Object.fromEntries(kept), 'content-type': 'application/json'};
};

/**
 * WebSocket connections, which no middleware sees: node hands an upgrade to the server's `upgrade` event. Beside
 * koaShield() or expressShield() on the same kernel, with the options expressShield() takes, each a function of the
 * upgrade's request. Three calls, each true where the Shield refuses, and never a throw — a failure of the kernel's
 * own passes:
 *
 * - `upgrade(req, socket)` before the library takes the connection: judged as the GET it is. A refusal is written on
 *   `socket` and the socket closed; without `socket` nothing is written, for a library that answers itself (ws'
 *   verifyClient).
 * - `caller(req, told)` once the app knows who is calling, often by the connection's first message: `told` as
 *   shieldAgain() takes it. What depends on the caller is judged here. A later call replaces the caller.
 * - `message(req, body)` for each operation sent over the connection, before it runs: judged as the POST with that
 *   JSON body, parsed or as text, by the caller `caller()` named, so a virtual patch and a rate rule hold here. `path` is the address
 *   the same operations have over HTTP, which the rules name; without it the upgrade's own. Not for a message that
 *   carries a credential.
 *
 * The app closes the connection, or answers an error to the message, where a call after the upgrade says true. A
 * connection that stays open is judged again once the kernel holds other rules (SOCKET_CHECK_MS): one they refuse is
 * handed to `close`, a function of its upgrade's request, or its socket is destroyed.
 *
 * A connection has no answer to witness: it hands out no decoy, and no message is armed or held for a question
 */
export function socketShield(kernel, {consent, authed = null, session = null, user = null, ip = null, can = null, nonce = null, options = {},
	caseless = true, roles = null, staff = null, credential = null, path = '', close = null} = {}) {
	const own = {authed, session, user, ip, can, nonce, staff, credential, options, caseless, named: Facts.rolesOf(roles)};
	// what is known of a connection, by its upgrade's request, and the requests of those that are open
	const connections = new WeakMap();
	const open = new Set();
	let timer = null;
	let checking = false;
	const digest = () => asked(() => kernel.ruleset()?.digest, null) ?? null;
	const refuses = (verdict) => verdict?.isBlock?.() === true;
	// `work` with what it reports sent now, under one trace id
	const said = (facts, trace, status, work) => {
		try {
			reporting(kernel, facts, socketAnswer(status), () => trace, work);
		} catch {
			// counting and reporting are best-effort
		}
	};
	const kept = (req) => {
		let one = connections.get(req) ?? null;
		if (one === null) {
			one = {
				trace: traceOf(asked(() => req.headers?.traceparent, '')) ?? randomBytes(16).toString('hex'),
				// read while the socket is open: a closed one has no address
				peer: req.socket?.remoteAddress ?? '',
				told: null, verdict: null, seen: {}, settled: false, wait: null, digest: null,
			};
			connections.set(req, one);
			stays(req, one);
		}
		
		return one;
	};
	// the verdict that stands, counted and reported once
	const settle = (one, status = 0) => {
		clearTimeout(one.wait);
		if (one.settled || one.verdict === null || one.seen.facts === undefined) {
			return;
		}
		one.settled = true;
		said(one.seen.facts, one.trace, status, () => kernel.settle(one.verdict, one.seen.facts, one.seen.consent));
	};
	// a connection from its first call to its socket's close
	const stays = (req, one) => {
		if (typeof req.socket?.once !== 'function' || req.socket.destroyed === true) {
			return;
		}
		open.add(req);
		req.socket.once('close', () => {
			open.delete(req);
			settle(one);
			if (open.size === 0) {
				clearInterval(timer);
				timer = null;
			}
		});
		timer ??= setInterval(check, SOCKET_CHECK_MS);
		timer.unref?.();
	};
	// the connection judged again behind `first`, by what is known of its caller now; what this verdict holds beyond a
	// first one that was counted already is told too
	const again = (req, one, first) => {
		const seen = {};
		const judging = {
			judge: (facts, decided) => (first === null ? kernel.judge(facts, decided) : kernel.rejudge(first, facts, decided)),
			unreadable: (decided) => kernel.unreadable?.(decided) ?? null,
		};
		one.digest = digest();
		const verdict = verdictOf(judging, consent, req, () => nodeFacts(kernel, addressed(req, one), own, one.told, true), null, '', seen, false);
		if (verdict === null || seen.facts === undefined) {
			return refuses(verdict);
		}
		one.verdict = verdict;
		one.seen = seen;
		const more = one.settled ? beyond(first ?? Verdict.pass(''), verdict) : null;
		if (more !== null) {
			said(seen.facts, one.trace, 0, () => {
				kernel.count(more);
				kernel.report(more, seen.facts);
			});
		}
		settle(one);
		
		return refuses(verdict);
	};
	// the open connections under the rules the kernel holds now, SOCKET_SLICE of them before other work has its turn
	const check = async () => {
		if (checking) {
			return;
		}
		checking = true;
		try {
			const now = digest();
			let judged = 0;
			for (const req of [...open]) {
				const one = connections.get(req);
				if (one.digest === now || open.has(req) === false) {
					continue;
				}
				if (++judged % SOCKET_SLICE === 0) {
					await new Promise((resolve) => setImmediate(resolve));
				}
				// no new request: a rate rule counts none
				const first = one.verdict === null ? null : one.verdict.with(one.verdict.also, true);
				if (again(req, one, first)) {
					open.delete(req);
					if (typeof close === 'function') {
						asked(() => close(req), null);
					} else {
						req.socket.destroy();
					}
				}
			}
		} catch {
			// the next check asks again
		} finally {
			checking = false;
		}
	};
	
	return {
		upgrade(req, socket = null) {
			try {
				const one = kept(req);
				one.digest = digest();
				one.verdict = verdictOf(kernel, consent, req, () => nodeFacts(kernel, req, own, null, true), null, '', one.seen, false);
				if (refuses(one.verdict) === false) {
					// the caller is named within moments, or never: a connection may stay open for hours
					one.wait = setTimeout(() => settle(one), LOOK_WAIT_MS);
					one.wait.unref?.();
					
					return false;
				}
				open.delete(req);
				settle(one, one.verdict.status());
				if (socket !== null) {
					// node took its own listeners off an upgraded socket: a reset with none left ends the process
					socket.on('error', () => {});
					socket.once('finish', () => socket.destroy());
					socket.end(refusedUpgrade(one.verdict));
				}
				
				return true;
			} catch {
				return false;
			}
		},
		caller(req, told = {}) {
			try {
				const one = kept(req);
				one.told = told !== null && typeof told === 'object' ? told : {};
				if (typeof one.told.staff === 'boolean') {
					kernel.staffTold?.(true);
				}
				
				return again(req, one, one.verdict);
			} catch {
				return false;
			}
		},
		message(req, body) {
			try {
				const one = kept(req);
				const address = path === '' ? {} : {url: path, originalUrl: path};
				const sent = {
					...addressed(req, one),
					...address,
					method: 'POST',
					headers: messageHeaders(req.headers),
					body,
				};
				const seen = {};
				const verdict = verdictOf(kernel, consent, req, () => nodeFacts(kernel, sent, own, one.told, true), null, '', seen, false);
				if (verdict !== null && seen.facts !== undefined) {
					said(seen.facts, randomBytes(16).toString('hex'), 0, () => kernel.settle(verdict, seen.facts, seen.consent));
				}
				
				return refuses(verdict);
			} catch {
				return false;
			}
		},
	};
}

/** the upgrade's request with the address its connection came from, which a closed socket no longer names */
const addressed = (req, one) => ({
	method: req.method,
	url: req.url,
	originalUrl: req.originalUrl,
	headers: req.headers,
	cookies: req.cookies,
	socket: {remoteAddress: one.peer},
});

/**
 * A GraphQL document, read as far as a mark needs one (Kernel.markOf()): whether a value is a document whose
 * strings are plain, and where its arguments open. The quotes in such a value are the document's own and the
 * words around them its fields' names, so a quote beside a word of SQL says nothing of its caller. And the name
 * behind the `(` of its arguments is an argument's, so `(data:` there begins no link.
 *
 * The grammar is read, not the tokens alone, so that what passes is a statement nowhere a value is put into SQL.
 * In no quotes it is none: each string stands behind a name and a colon, in parentheses. In a statement's single
 * quotes it ends nothing, for it holds none. In double quotes what a statement would run is the strings, and a
 * plain one holds no quote, no backslash, no control byte, nothing that opens a comment in SQL and no word of
 * SQL. A comment holds no quote and no backslash. A page reads a link at a value's beginning or behind the `=`
 * of an attribute: a document begins with `{` or a word of its own, and no `=` stands before its arguments. Read
 * as bytes, a character a byte
 */
export class Graphql {
	/** the words an operation begins with where it does not begin with `{`, and the one a fragment does */
	static OPERATIONS = ['query', 'mutation', 'subscription'];
	static FRAGMENT = 'fragment';
	/** the word before the type a fragment is of */
	static ON = 'on';
	/** how deep selections, lists and objects may nest */
	static DEPTH = 32;
	/** the bytes of one request's documents that are read for their strings (strings()), over all of them */
	static STRINGS_BYTES = 32768;
	/** a number as a document writes one, and the bytes one is written with */
	static #NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?/y;
	static #NUMBER_BYTES = /[-+.0-9eE]*/y;
	#text;
	#end;
	/** the text is the beginning of a longer one */
	#cut;
	#at = 0;
	/** the cut text ended amid a document: what was read is one's beginning */
	#over = false;
	/** a comment held a quote or a backslash */
	#spoilt = false;
	#depth = 0;
	/** what the strings hold, a line each */
	#strings = '';
	/** where arguments open: the place of each `(` */
	#opens = [];
	
	constructor(text, cut) {
		this.#text = text;
		this.#end = text.length;
		this.#cut = cut;
	}
	
	/**
	 * Where the arguments of a GraphQL document open, the place of each `(`, when the value is a document whose
	 * strings are plain; null for any other value. Only the first Armed.VALUE_BYTES bytes are read: a longer value
	 * may end anywhere, a shorter one is a whole document. `seen.documents` is how many bytes a request's pass may
	 * still read as GraphQL: a value that no longer fits in them is not read
	 */
	static opens(value, seen = null) {
		const cut = value.length > Armed.VALUE_BYTES;
		const text = cut ? value.slice(0, Armed.VALUE_BYTES) : value;
		if (seen !== null && text.length > seen.documents) {
			return null;
		}
		const reader = new Graphql(text, cut);
		const read = reader.#document();
		if (seen !== null) {
			// what was read counts, a document or not
			seen.documents -= reader.#at;
		}
		const plain = read && reader.#spoilt === false && Armed.SQL_WORD.test(reader.#strings) === false;
		
		return plain ? reader.#opens : null;
	}
	
	/** whether a value is a GraphQL document whose strings are plain */
	static plain(value) {
		return Graphql.opens(value) !== null;
	}
	
	/** a text with a blank where each of a document's arguments opens: what it holds beside their first names */
	static closed(text, opens) {
		const bytes = text.split('');
		for (const at of opens) {
			bytes[at] = ' ';
		}
		
		return bytes.join('');
	}
	
	/**
	 * The strings a GraphQL document holds, in its order, each as its server hands it to the app: every escape decoded,
	 * a block string without the indent its lines share and without its blank first and last lines. Read by tokens,
	 * not by the grammar: `"`, `"""` and `#` alone say where a string stands, so whatever a server's lexer reads as a
	 * string is one here, and what stands between them is passed over unread. [] for a text with no `{` outside its
	 * strings and comments: every operation and every fragment has one, so such a text is no document (a search field
	 * named `query`). `limit` strings at most; one the text ends in is none. Bytes in, bytes out, a character a byte —
	 * the PHP twin's strings()
	 *
	 * @returns {string[]}
	 */
	static strings(text, limit = Infinity) {
		// no string without a quote, and no document without a `{`
		if (text.includes('"') === false || text.includes('{') === false) {
			return [];
		}
		const found = [];
		const end = text.length;
		let braced = false;
		let at = 0;
		// to the limit, and on to a `{` where none stood yet: that alone says whether what was found counts
		while (at < end && (found.length < limit || braced === false)) {
			const byte = text.charCodeAt(at);
			if (byte === 0x23) {
				// a comment runs to its line's end, its quotes with it
				at = Graphql.#lineEnd(text, at + 1, end);
				continue;
			}
			if (byte !== 0x22) {
				braced ||= byte === 0x7b;
				at++;
				continue;
			}
			const block = text.startsWith('"""', at);
			const close = block ? Graphql.#blockEnd(text, at + 3) : Graphql.#stringEnd(text, at + 1);
			if (close === -1) {
				break;
			}
			if (found.length < limit) {
				found.push(block ? Graphql.#block(text, at + 3, close) : Graphql.#unescaped(text.slice(at + 1, close)));
			}
			at = close + (block ? 3 : 1);
		}
		
		return braced ? found : [];
	}
	
	/** where the line ends that `from` stands in: at its `\n` or `\r`, or at `end` */
	static #lineEnd(text, from, end) {
		let at = from;
		while (at < end && text.charCodeAt(at) !== 0x0a && text.charCodeAt(at) !== 0x0d) {
			at++;
		}
		
		return at;
	}
	
	/** where the string that opened before `from` closes, -1 where the text ends first; a backslash takes the byte behind it along */
	static #stringEnd(text, from) {
		for (let at = from; at < text.length; at++) {
			const byte = text.charCodeAt(at);
			if (byte === 0x22) {
				return at;
			}
			at += byte === 0x5c ? 1 : 0;
		}
		
		return -1;
	}
	
	/** where the block string that opened before `from` closes, -1 where the text ends first; `\"""` closes none */
	static #blockEnd(text, from) {
		for (let at = from; ;) {
			const close = text.indexOf('"""', at);
			if (close === -1 || text.charCodeAt(close - 1) !== 0x5c) {
				return close;
			}
			at = close + 3;
		}
	}
	
	/**
	 * The value of the block string written from `from` to `to`: `\"""` is `"""`, the indent its lines share is taken
	 * off each but the first, which stands behind the quotes, and the blank lines at both ends go. Taking the indent
	 * off can make a pattern match that the text as written does not, so it is taken off as a server takes it off
	 */
	static #block(text, from, to) {
		let common = Infinity;
		let first = -1;
		let last = -1;
		// line by line: the indent the lines share, and the first and the last line that is not blank
		for (let line = 0, at = from; at <= to; line++) {
			const dent = Graphql.#indentEnd(text, at, to);
			const stop = Graphql.#lineEnd(text, dent, to);
			if (dent < stop) {
				first = first === -1 ? line : first;
				last = line;
				common = line > 0 && dent - at < common ? dent - at : common;
			}
			at = Graphql.#lineBehind(text, stop, to);
		}
		if (last === -1) {
			return '';
		}
		// no line is kept longer than it is written
		const bytes = Buffer.allocUnsafe(to - from);
		let size = 0;
		for (let line = 0, at = from; line <= last; line++) {
			const stop = Graphql.#lineEnd(text, at, to);
			if (line > first) {
				bytes[size++] = 0x0a;
			}
			// the first line stands behind the quotes and keeps its blanks
			for (let byte = line === 0 ? at : Math.min(at + common, stop); line >= first && byte < stop; byte++) {
				bytes[size++] = text.charCodeAt(byte);
			}
			at = Graphql.#lineBehind(text, stop, to);
		}
		
		return bytes.toString('latin1', 0, size).replaceAll('\\"""', '"""');
	}
	
	/** where the blanks and tabs end that stand at `from` */
	static #indentEnd(text, from, end) {
		let at = from;
		while (at < end && (text.charCodeAt(at) === 0x20 || text.charCodeAt(at) === 0x09)) {
			at++;
		}
		
		return at;
	}
	
	/** where the line begins behind the one that ends at `stop`, `\r\n` being one line's end; past `end` where it was the last */
	static #lineBehind(text, stop, end) {
		if (stop >= end) {
			return end + 1;
		}
		
		return stop + (text.charCodeAt(stop) === 0x0d && stop + 1 < end && text.charCodeAt(stop + 1) === 0x0a ? 2 : 1);
	}
	
	/** a string's value, each escape decoded; a backslash that begins none stays, and what stands behind it is read on */
	static #unescaped(raw) {
		if (raw.includes('\\') === false) {
			return raw;
		}
		// no escape is written shorter than the bytes it stands for
		const bytes = Buffer.allocUnsafe(raw.length);
		let size = 0;
		for (let at = 0; at < raw.length; at++) {
			const byte = raw.charCodeAt(at);
			if (byte !== 0x5c) {
				bytes[size++] = byte;
				continue;
			}
			const letter = raw.charCodeAt(at + 1);
			const simple = Graphql.#escaped(letter);
			if (simple !== -1) {
				bytes[size++] = simple;
				at++;
				continue;
			}
			const [point, length] = letter === 0x75 ? Graphql.#unicode(raw, at) : [0, 0];
			if (length === 0) {
				bytes[size++] = 0x5c;
				continue;
			}
			size = Graphql.#utf8(bytes, size, point);
			at += length - 1;
		}
		
		return bytes.toString('latin1', 0, size);
	}
	
	/** the byte a backslash and one letter stand for, by the letter's byte; -1 where the two are no escape */
	static #escaped(letter) {
		switch (letter) {
			case 0x22: case 0x5c: case 0x2f: return letter;
			case 0x62: return 0x08;
			case 0x66: return 0x0c;
			case 0x6e: return 0x0a;
			case 0x72: return 0x0d;
			case 0x74: return 0x09;
			default: return -1;
		}
	}
	
	/**
	 * The character of the escape that stands at `slash` — `\uXXXX`, two of them that are one character's pair, or
	 * `\u{…}` with any number of digits — and how long it is written; [0, 0] where none stands there. Half a pair
	 * is no character: the replacement character stands for it
	 */
	static #unicode(raw, slash) {
		if (raw.charCodeAt(slash + 2) === 0x7b) {
			let at = slash + 3;
			let point = 0;
			// no character's number is above 0x10ffff, so a number that passed it is read no further
			for (let digit = Graphql.#hex(raw.charCodeAt(at)); digit !== -1 && point <= 0x10ffff; digit = Graphql.#hex(raw.charCodeAt(++at))) {
				point = point * 16 + digit;
			}
			if (at === slash + 3 || raw.charCodeAt(at) !== 0x7d || point > 0x10ffff) {
				return [0, 0];
			}
			
			return [point >= 0xd800 && point <= 0xdfff ? 0xfffd : point, at + 1 - slash];
		}
		const point = Graphql.#hex4(raw, slash + 2);
		if (point === -1) {
			return [0, 0];
		}
		const paired = point >= 0xd800 && point <= 0xdbff && raw.charCodeAt(slash + 6) === 0x5c && raw.charCodeAt(slash + 7) === 0x75;
		const low = paired ? Graphql.#hex4(raw, slash + 8) : -1;
		if (low >= 0xdc00 && low <= 0xdfff) {
			return [0x10000 + ((point - 0xd800) << 10) + (low - 0xdc00), 12];
		}
		
		return [point >= 0xd800 && point <= 0xdfff ? 0xfffd : point, 6];
	}
	
	/** the number four hex digits write at a place, -1 where they do not stand there */
	static #hex4(raw, at) {
		let point = 0;
		for (let digit = 0; digit < 4; digit++) {
			const value = Graphql.#hex(raw.charCodeAt(at + digit));
			if (value === -1) {
				return -1;
			}
			point = point * 16 + value;
		}
		
		return point;
	}
	
	/** a hex digit's value by its byte, -1 for any other byte and past a text's end */
	static #hex(byte) {
		if (byte >= 0x30 && byte <= 0x39) {
			return byte - 0x30;
		}
		const letter = byte | 0x20;
		
		return letter >= 0x61 && letter <= 0x66 ? letter - 0x57 : -1;
	}
	
	/** a character written as UTF-8 into `bytes` at `size`; the size behind it */
	static #utf8(bytes, size, point) {
		let at = size;
		if (point < 0x80) {
			bytes[at++] = point;
		} else if (point < 0x800) {
			bytes[at++] = 0xc0 | (point >> 6);
			bytes[at++] = 0x80 | (point & 0x3f);
		} else if (point < 0x10000) {
			bytes[at++] = 0xe0 | (point >> 12);
			bytes[at++] = 0x80 | ((point >> 6) & 0x3f);
			bytes[at++] = 0x80 | (point & 0x3f);
		} else {
			bytes[at++] = 0xf0 | (point >> 18);
			bytes[at++] = 0x80 | ((point >> 12) & 0x3f);
			bytes[at++] = 0x80 | ((point >> 6) & 0x3f);
			bytes[at++] = 0x80 | (point & 0x3f);
		}
		
		return at;
	}
	
	/** one definition at least, and nothing else. Every reader below answers #over where it fails: true past a cut */
	#document() {
		let definitions = 0;
		for (;;) {
			if (this.#peek() === -1) {
				return definitions > 0;
			}
			if (this.#definition() === false) {
				return false;
			}
			if (this.#over) {
				return true;
			}
			definitions++;
		}
	}
	
	/** a selection alone, an operation or a fragment */
	#definition() {
		if (this.#peek() === 0x7b) {
			return this.#selections();
		}
		const word = this.#name();
		if (word === Graphql.FRAGMENT) {
			const name = this.#name();
			if (name === '' || name === Graphql.ON || this.#name() !== Graphql.ON || this.#name() === '') {
				return this.#over;
			}
			
			return this.#directives(false) && this.#selections();
		}
		if (Graphql.OPERATIONS.includes(word) === false) {
			return this.#over;
		}
		// an operation may carry a name
		this.#name();
		if (this.#peek() === 0x28 && this.#variables() === false) {
			return false;
		}
		
		return this.#directives(false) && this.#selections();
	}
	
	/** `{`, one selection at least, `}` */
	#selections() {
		if (this.#take(0x7b) === false || ++this.#depth > Graphql.DEPTH) {
			return this.#over;
		}
		let count = 0;
		for (;;) {
			if (this.#take(0x7d)) {
				this.#depth--;
				
				return count > 0;
			}
			if (this.#over || this.#selection() === false) {
				return this.#over;
			}
			count++;
		}
	}
	
	/** a field, with or without another name before it, or a spread */
	#selection() {
		if (this.#peek() === 0x2e) {
			return this.#spread();
		}
		if (this.#name() === '' || (this.#take(0x3a) && this.#name() === '')) {
			return this.#over;
		}
		if (this.#peek() === 0x28 && this.#arguments(false) === false) {
			return false;
		}
		
		return this.#directives(false) && (this.#peek() !== 0x7b || this.#selections());
	}
	
	/** `...` and a fragment's name, or a selection of a type's own */
	#spread() {
		const text = this.#text;
		if (text.startsWith('...', this.#at) === false) {
			// a cut may fall amid the dots
			const dots = text.slice(this.#at);
			this.#over = this.#cut && (dots === '.' || dots === '..');
			
			return this.#over;
		}
		this.#at += 3;
		const name = this.#name();
		if (name !== '' && name !== Graphql.ON) {
			return this.#directives(false);
		}
		if (name === Graphql.ON && this.#name() === '') {
			return this.#over;
		}
		
		return this.#directives(false) && this.#selections();
	}
	
	/** `(`, one `name: value` at least, `)`; a constant one holds no variable */
	#arguments(constant) {
		this.#opens.push(this.#at);
		this.#at++;
		let count = 0;
		for (;;) {
			if (this.#take(0x29)) {
				return count > 0;
			}
			if (this.#over || this.#name() === '' || this.#take(0x3a) === false || this.#value(constant) === false) {
				return this.#over;
			}
			count++;
		}
	}
	
	/** `(`, one `$name: type` at least, each with or without `= value` and directives, `)` */
	#variables() {
		this.#at++;
		let count = 0;
		for (;;) {
			if (this.#take(0x29)) {
				return count > 0;
			}
			const typed = this.#over === false && this.#take(0x24) && this.#name() !== '' && this.#take(0x3a) && this.#type();
			if (typed === false || (this.#take(0x3d) && this.#value(true) === false) || this.#directives(true) === false) {
				return this.#over;
			}
			count++;
		}
	}
	
	/** a type's name or a list of a type, each with or without `!` */
	#type() {
		if (this.#take(0x5b)) {
			if (++this.#depth > Graphql.DEPTH || this.#type() === false || this.#take(0x5d) === false) {
				return this.#over;
			}
			this.#depth--;
		} else if (this.#name() === '') {
			return this.#over;
		}
		this.#take(0x21);
		
		return true;
	}
	
	/** any number of `@name`, each with or without arguments */
	#directives(constant) {
		while (this.#take(0x40)) {
			if (this.#name() === '') {
				return this.#over;
			}
			if (this.#peek() === 0x28 && this.#arguments(constant) === false) {
				return false;
			}
		}
		
		return true;
	}
	
	/** a string, a number, a list, an object, a name (an enum's value, true, false, null) or, in no constant, a variable */
	#value(constant) {
		const byte = this.#peek();
		if (byte === 0x22) {
			return this.#string();
		}
		if (byte === 0x2d || (byte >= 0x30 && byte <= 0x39)) {
			return this.#number();
		}
		if (byte === 0x5b || byte === 0x7b) {
			return this.#nested(byte, constant);
		}
		if (byte === 0x24) {
			if (constant) {
				return false;
			}
			this.#at++;
		}
		
		return this.#name() !== '' || this.#over;
	}
	
	/** a list's values or an object's `name: value`, to the bracket that closes the one it opened with */
	#nested(open, constant) {
		this.#at++;
		if (++this.#depth > Graphql.DEPTH) {
			return false;
		}
		for (;;) {
			// `]` and `}` stand two behind `[` and `{`
			if (this.#take(open + 2)) {
				this.#depth--;
				
				return true;
			}
			const named = open === 0x5b || (this.#name() !== '' && this.#take(0x3a));
			if (this.#over || named === false || this.#value(constant) === false) {
				return this.#over;
			}
		}
	}
	
	/** a plain string, kept for the look at its words; a block string is none, it holds what it likes */
	#string() {
		const text = this.#text;
		if (text.startsWith('"""', this.#at)) {
			return false;
		}
		const from = this.#at + 1;
		let stop = from;
		for (; stop < this.#end; stop++) {
			const byte = text.charCodeAt(stop);
			if (byte === 0x22) {
				break;
			}
			// a quote, a backslash, a control byte or `#`
			if (byte < 0x20 || byte === 0x27 || byte === 0x5c || byte === 0x60 || byte === 0x23) {
				return false;
			}
		}
		const held = text.slice(from, stop);
		if (held.includes('--') || held.includes('/*')) {
			return false;
		}
		this.#strings += `\n${held}`;
		// one the cut text ends in is read as far as it goes
		this.#over = stop === this.#end && this.#cut;
		this.#at = Math.min(stop + 1, this.#end);
		
		return stop < this.#end || this.#over;
	}
	
	/** a number, with no letter and no digit right behind it */
	#number() {
		const text = this.#text;
		Graphql.#NUMBER_BYTES.lastIndex = this.#at;
		Graphql.#NUMBER_BYTES.test(text);
		// a cut may fall amid a number
		if (this.#cut && Graphql.#NUMBER_BYTES.lastIndex === this.#end) {
			this.#at = this.#end;
			this.#over = true;
			
			return true;
		}
		Graphql.#NUMBER.lastIndex = this.#at;
		if (Graphql.#NUMBER.test(text) === false) {
			return false;
		}
		this.#at = Graphql.#NUMBER.lastIndex;
		const next = this.#at < this.#end ? text.charCodeAt(this.#at) : -1;
		
		return Graphql.#nameByte(next, true) === false;
	}
	
	/** the name that stands next, '' for none; one the cut text ends in may be the beginning of any */
	#name() {
		if (Graphql.#nameByte(this.#peek(), false) === false) {
			return '';
		}
		const text = this.#text;
		let stop = this.#at + 1;
		while (stop < this.#end && Graphql.#nameByte(text.charCodeAt(stop), true)) {
			stop++;
		}
		const name = text.slice(this.#at, stop);
		this.#at = stop;
		this.#over = stop === this.#end && this.#cut;
		
		return name;
	}
	
	/** whether the byte stands next, which is then passed */
	#take(byte) {
		if (this.#peek() !== byte) {
			return false;
		}
		this.#at++;
		
		return true;
	}
	
	/** the byte that stands next, blanks, commas and comments passed over; -1 at the end and at a comment that is spoilt */
	#peek() {
		const text = this.#text;
		const end = this.#end;
		let at = this.#at;
		while (at < end) {
			const byte = text.charCodeAt(at);
			if (byte === 0x20 || byte === 0x0a || byte === 0x09 || byte === 0x0d || byte === 0x2c) {
				at++;
				continue;
			}
			if (byte !== 0x23) {
				this.#at = at;
				
				return byte;
			}
			// a comment runs to its line's end
			const comment = at;
			for (at++; at < end; at++) {
				const held = text.charCodeAt(at);
				if (held === 0x0a || held === 0x0d) {
					break;
				}
				if (held === 0x22 || held === 0x27 || held === 0x60 || held === 0x5c) {
					this.#spoilt = true;
					this.#at = comment;
					
					return -1;
				}
			}
		}
		this.#at = end;
		this.#over = this.#cut;
		
		return -1;
	}
	
	/** whether a byte is one a name is written with: a letter or `_`, past its first a digit too */
	static #nameByte(byte, later) {
		return (byte >= 0x61 && byte <= 0x7a) || (byte >= 0x41 && byte <= 0x5a) || byte === 0x5f || (later && byte >= 0x30 && byte <= 0x39);
	}
}

/**
 * A request the kernel let pass and armed (Kernel's arm()): the marks its values carried and the watching rules it
 * matched, and what the host then saw the app do with it. A witness only watches: nothing here changes a statement,
 * a fetch or an answer. The values are kept to compare with, never reported (extra()). Values, statements and
 * answers are read as bytes, a character a byte
 */
export class Armed {
	/** the kind a landed request is reported under */
	static KIND = 'shield_landed';
	static MESSAGE = 'shield saw an armed request land';
	static DATABASE = 'database';
	static FETCH = 'fetch';
	static USERS = 'users';
	static CONTENT = 'content';
	static TIME = 'time';
	/** the app's call to an address inside its own network, which the request named, went out (reached()) */
	static INSIDE = 'inside';
	/** the witnesses, in the order a report names them */
	static WITNESSES = [Armed.DATABASE, Armed.FETCH, Armed.USERS, Armed.CONTENT, Armed.TIME, Armed.INSIDE];
	/** the seconds after the answer in which a witness that speaks is still reported, and how often for one request */
	static LATE_SECONDS = 30;
	static LATE_MAX = 2;
	/** the milliseconds a late report waits for more words: a call that is asked for and goes out is told at once */
	static LATE_WAIT_MS = 250;
	static MARK_SQL = 'sql';
	static MARK_SLEEP = 'sleep';
	static MARK_PATH = 'path';
	static MARK_WRAPPER = 'wrapper';
	static MARK_OBJECT = 'object';
	static MARK_MARKUP = 'markup';
	static MARK_HOST = 'host';
	/** a role with an administrator's rights, named by a value or a key (Kernel.roleClaimed()); the mark carries the name as `role` */
	static MARK_ROLE = 'role';
	/** the blanks around a role's name that a value which is the name alone may hold */
	static ROLE_BLANKS = 8;
	/** what the users witness may say */
	static ADMIN_CREATED = 'admin_created';
	static ROLE_RAISED = 'role_raised';
	static REGISTRATION_OPENED = 'registration_opened';
	static DEFAULT_ROLE_RAISED = 'default_role_raised';
	static USER_WORDS = [Armed.ADMIN_CREATED, Armed.ROLE_RAISED, Armed.REGISTRATION_OPENED, Armed.DEFAULT_ROLE_RAISED];
	static SAW_PASSWD = 'passwd';
	static SAW_SQL_ERROR = 'sql_error';
	static SAW_SECRETS = 'secrets';
	static SAW_ECHO = 'echo';
	/** the string values of one request that are looked at for marks, and the bytes of one value */
	static VALUES_MAX = 64;
	static VALUE_BYTES = 2048;
	/**
	 * The character references one request's pass decodes, over all its values: past them a value is read as
	 * written, so the pass costs no more for a body made of references
	 */
	static REFERENCES_MAX = 1024;
	/**
	 * The bytes one request's pass reads as GraphQL, over all its values: a value that no longer fits in them keeps
	 * the marks it is written with, so the pass costs no more for a request made of documents. A JSON body that is
	 * looked at holds no more (BODY_MAX)
	 */
	static DOCUMENT_BYTES = 4096;
	/** a numeric character reference to an ASCII character, decimal or hexadecimal; one to any other character is none */
	static NUMERIC_REFERENCE = /&#(?:[xX]0*([0-7]?[0-9a-fA-F])(?![0-9a-fA-F])|0*(1[01][0-9]|12[0-7]|[0-9]{1,2})(?![0-9]));?/;
	/** every character the patterns of markup can match: a text that gained none of them holds what it held */
	static MARKUP_CHARACTER = /[\x00-\x20!"'(/:<=?`A-Za-z]/;
	/**
	 * A javascript:, vbscript: or data: scheme at the start or after a quote, `=` or `(`, control characters and
	 * spaces between its letters passed over as a browser does
	 */
	static SCHEME = /(?:^|["'`=(])[\x00-\x20]*(?:j[\x00-\x20]*a[\x00-\x20]*v[\x00-\x20]*a[\x00-\x20]*s[\x00-\x20]*c[\x00-\x20]*r[\x00-\x20]*i[\x00-\x20]*p[\x00-\x20]*t|v[\x00-\x20]*b[\x00-\x20]*s[\x00-\x20]*c[\x00-\x20]*r[\x00-\x20]*i[\x00-\x20]*p[\x00-\x20]*t|d[\x00-\x20]*a[\x00-\x20]*t[\x00-\x20]*a)[\x00-\x20]*:/i;
	/** a named character reference markup is written with, and what each stands for */
	static NAMED_REFERENCE = /&(?:lt|gt|quot|apos|colon|lpar|rpar|tab|newline|amp);/i;
	static NAMED = {'&lt;': '<', '&gt;': '>', '&quot;': '"', '&apos;': "'", '&colon;': ':', '&lpar;': '(', '&rpar;': ')', '&tab;': '\t',
		'&newline;': '\n', '&amp;': '&'};
	/** the elements of one request's bags that are looked at in all, a string or not */
	static VISITS_MAX = 512;
	/** how deep a nested bag is walked */
	static DEPTH = 4;
	static MARKS_MAX = 8;
	static SIGNS_MAX = 4;
	static RULES_MAX = 4;
	/**
	 * the declared body size up to which a body the kernel reads itself, and a JSON document, is looked at: the PHP twin
	 * decodes such a body where no rule did, and a decode costs by the byte whatever the body holds
	 */
	static BODY_MAX = 4096;
	/**
	 * the declared body size up to which a form the host handed is looked at: its fields are parsed already, and the
	 * engine lists a bag's keys whole before the first is read, so the size bounds what a listing costs
	 */
	static FORM_MAX = 65536;
	/** the shortest and the longest value looked for in a statement */
	static NEEDLE_MIN = 3;
	static NEEDLE_MAX = 512;
	/** the bytes of one statement that are looked at, and the places of one value in it that are read */
	static STATEMENT_MAX = 65536;
	static PLACES_MAX = 8;
	/** the bytes of an answer that are kept to look at */
	static ANSWER_MAX = 262144;
	/** the marks the content witness can speak for */
	static CONTENT_MARKS = [Armed.MARK_PATH, Armed.MARK_WRAPPER, Armed.MARK_SQL, Armed.MARK_SLEEP, Armed.MARK_MARKUP];
	/** the shortest markup whose return in the answer counts */
	static ECHO_MIN = 8;
	/** the longest sleep a payload may ask for and still be a mark */
	static SLEEP_MAX = 30;
	/** the hour a witness is reported once in for the same parameters and address, and five times in all */
	static HOUR = 3600;
	static PER_HOUR = 5;
	static PER_MINUTE = 20;
	/** a parameter's name as a report may carry it */
	static PARAM = /^[A-Za-z0-9_.\[\]-]{1,64}$/;
	/** a value that can carry no mark holds none of these bytes */
	static MARK_BYTES = /['"<:(=&\/\\]/;
	static SQL_WORD = /(?<![A-Za-z0-9_])(?:select|union|insert|update|delete|drop|or|and|having|where|from|order|group|like|into|sleep|benchmark|waitfor|exec)(?![A-Za-z0-9_])/i;
	static SLEEP = /(?<![A-Za-z0-9_])(?:pg_)?sleep[\x09-\x0d\x20]*\([\x09-\x0d\x20]*([0-9]{1,2})[\x09-\x0d\x20]*\)|waitfor[\x09-\x0d\x20]+delay[\x09-\x0d\x20]+['"]0{1,2}:0{1,2}:([0-9]{1,2})['"]/i;
	static CLIMB = /(?:^|[\/\\])\.\.[\/\\]/;
	static WRAPPER = /(?<![A-Za-z0-9])(?:php|phar|expect|zip|glob|file|zlib|data|compress\.zlib|compress\.bzip2|ogg|rar|ssh2\.[a-z]{2,8}):\/\//i;
	static OBJECT = /(?:^|[;{|])[OC]:\+?[0-9]{1,9}:"/;
	static PASSWD = /root:[^:\n]{0,64}:0:0:/;
	static SQL_ERROR = /You have an error in your SQL syntax|SQLSTATE\[[0-9A-Z]{5}\]|WordPress database error|mysqli?_[a-z_]{3,32}\(\)|PG::[A-Z][A-Za-z]{2,40}Error|ORA-[0-9]{5}|unterminated quoted string|Unclosed quotation mark|SQLITE_ERROR|near "[^"\n]{1,40}": syntax error/;
	static SECRET_NAMES = /DB_(?:USER|HOST)/;
	#marks;
	#rules;
	#started;
	/** what each witness that spoke saw */
	#signs = new Map();
	/** the answer's first bytes as the host handed them (heard()) */
	#answer = '';
	/** whether a trusted caller turned out to have sent the request (disarm()) */
	#off = false;
	/** whether a signed-in member sent the request, no visitor */
	#member;
	/** the caller's address, for what the inside witness speaks for */
	#ip;
	/** each witness's sight as it was last reported (keyed()), by the witness */
	#told = new Map();
	/** what the host does once a witness speaks after the answer went out (later()), until when, and how often still */
	#late = null;
	#lateUntil = 0;
	#lateLeft = 0;
	/** whether a late report waits for the running code's turn to end */
	#stirred = false;
	/** whether the answer went out (later()) */
	#after = false;
	/** the minute's count a hold of this request took its place in (placed()) */
	#placed = '';
	
	/**
	 * `marks` as Kernel.marksOf() gives them, `rules` the watching rules the request matched, `started` when it began, in
	 * milliseconds, `member` true for a signed-in caller who is no staff, `ip` the caller's address
	 */
	constructor(marks, rules, started, member = false, ip = '') {
		this.#marks = marks;
		this.#rules = rules;
		this.#started = started;
		this.#member = member === true;
		this.#ip = String(ip ?? '');
	}
	
	/** whether a signed-in member sent the request */
	member() {
		return this.#member;
	}
	
	/** a text or a buffer as bytes, a character a byte */
	static #bytes(given) {
		return given instanceof Uint8Array ? Buffer.from(given.buffer, given.byteOffset, given.byteLength).toString('latin1') : toBytes(given);
	}
	
	/** whether a mark of one of these kinds was carried */
	#carries(...kinds) {
		return this.#marks.some((mark) => mark.kinds.some((kind) => kinds.includes(kind)));
	}
	
	/**
	 * Whether what armed the request is a reason to hold it before the app runs it (Kernel's hold()): a watching rule
	 * it matched, a mark of any kind but MARK_HOST, or a host it named that is inside the site's own network
	 * (Kernel.inside()), whoever the caller is. Any other host it named arms the fetch witness and holds nothing: a
	 * link to another site is what a referrer, a profile and a webhook's address carry — the PHP twin's holdable()
	 */
	holdable() {
		return this.#rules.length > 0
			|| this.#marks.some((mark) => mark.kinds.some((kind) => kind !== Armed.MARK_HOST) || Kernel.inside(mark.host) !== '');
	}
	
	/** whether a witness can speak for this request at all: a host watches only what is wanted */
	wants(witness) {
		switch (witness) {
			case Armed.DATABASE:
				return this.#carries(Armed.MARK_SQL);
			case Armed.FETCH:
			case Armed.INSIDE:
				return this.#carries(Armed.MARK_HOST);
			case Armed.USERS:
				return true;
			case Armed.CONTENT:
				return this.#carries(...Armed.CONTENT_MARKS);
			case Armed.TIME:
				return this.#carries(Armed.MARK_SLEEP);
			default:
				return false;
		}
	}
	
	/**
	 * The request told to be a trusted caller's after it was armed: what a witness said is dropped and none speaks
	 * again. For a host that learns the caller at a second look (shieldAgain()); no PHP adapter arms before it knows
	 */
	disarm() {
		this.#off = true;
		this.#signs.clear();
	}
	
	/**
	 * What a second reading of the same request armed, taken in: the marks of the parameters this one holds none of,
	 * and the rules, each within its cap. Whether it took one in
	 */
	join(other) {
		const before = this.#marks.length + this.#rules.length;
		// who sent it is what the later reading knows
		this.#member = other.#member;
		for (const mark of other.#marks) {
			if (this.#marks.length < Armed.MARKS_MAX && this.#marks.some((held) => held.param === mark.param) === false) {
				this.#marks.push(mark);
			}
		}
		for (const rule of other.#rules) {
			if (this.#rules.length < Armed.RULES_MAX && this.#rules.includes(rule) === false) {
				this.#rules.push(rule);
			}
		}
		
		return this.#marks.length + this.#rules.length > before;
	}
	
	/** one more word for a witness, each once, SIGNS_MAX at most */
	#say(witness, word) {
		if (this.#off) {
			return;
		}
		const said = this.#signs.get(witness) ?? [];
		if (said.includes(word) === false && said.length < Armed.SIGNS_MAX) {
			this.#signs.set(witness, [...said, word]);
			this.#stir();
		}
	}
	
	/**
	 * The answer went out: a witness that speaks within LATE_SECONDS is still reported, by `report`, LATE_MAX times
	 * for this request — an app that calls an address a request named once the answer is sent tells of it too
	 */
	later(report, now = Date.now()) {
		this.#after = true;
		this.#late = typeof report === 'function' ? report : null;
		this.#lateUntil = now + Armed.LATE_SECONDS * 1000;
		this.#lateLeft = Armed.LATE_MAX;
	}
	
	/** a word said after the answer went out: the host is told LATE_WAIT_MS later, so the words of one call go out together */
	#stir() {
		if (this.#late === null || this.#stirred) {
			return;
		}
		if (this.#lateLeft <= 0 || Date.now() > this.#lateUntil) {
			// past the time or the count: the host's sender is let go
			this.#late = null;
			
			return;
		}
		this.#stirred = true;
		const wait = setTimeout(() => {
			this.#stirred = false;
			const report = this.#late;
			this.#lateLeft--;
			if (this.#lateLeft <= 0) {
				this.#late = null;
			}
			try {
				report?.();
			} catch {
				// a witness never breaks the app
			}
		}, Armed.LATE_WAIT_MS);
		// a report that waits keeps no process alive
		wait.unref?.();
	}
	
	/** whether a witness's sight is the one last reported for this request (sent()): it rides along with a later report and takes no cap again */
	told(witness) {
		return this.#told.get(witness) === this.keyed(witness);
	}
	
	/** whether a witness has a sight that was not reported yet */
	news() {
		return this.witnesses().some((witness) => this.told(witness) === false);
	}
	
	/** a report went out: what each witness said is what was told */
	sent() {
		for (const witness of this.witnesses()) {
			this.#told.set(witness, this.keyed(witness));
		}
	}
	
	/**
	 * The database witness: a statement the app runs. It speaks where a value that carried a quote stands in the
	 * statement as it was sent and that quote opens or closes a string there (quoted()): an escaped value does not
	 */
	statement(sql) {
		const whole = Armed.#bytes(sql);
		const text = whole.length > Armed.STATEMENT_MAX ? whole.slice(0, Armed.STATEMENT_MAX) : whole;
		for (const mark of this.#marks) {
			const {value} = mark;
			const sized = value.length >= Armed.NEEDLE_MIN && value.length <= Armed.NEEDLE_MAX;
			if (sized === false || mark.kinds.includes(Armed.MARK_SQL) === false) {
				continue;
			}
			const quote = value.search(/['"]/);
			let from = 0;
			for (let place = 0; place < Armed.PLACES_MAX; place++) {
				const at = text.indexOf(value, from);
				if (at === -1) {
					break;
				}
				if (Armed.quoted(text, at + quote)) {
					this.#say(Armed.DATABASE, mark.param);
					break;
				}
				from = at + 1;
			}
		}
	}
	
	/**
	 * Whether the quote at `at` of a statement is the statement's own: it opens a string, or closes the one it stands
	 * in. A quote after a backslash, one of a doubled pair and one inside a string of another quote are the string's
	 * content. Backticks open and close a name and take no backslash; comments are not read
	 */
	static quoted(sql, at) {
		if (at < 0 || at >= sql.length) {
			return false;
		}
		let inside = '';
		let i = 0;
		while (i < at) {
			const byte = sql[i];
			if (inside === '') {
				inside = byte === '\'' || byte === '"' || byte === '`' ? byte : '';
				i++;
				continue;
			}
			// the byte after a backslash, and the second quote of a doubled pair, are content
			const pair = (byte === '\\' && inside !== '`') || (byte === inside && sql[i + 1] === inside);
			if (pair === false && byte === inside) {
				inside = '';
			}
			i += pair ? 2 : 1;
		}
		// stepped over: the quote was escaped or doubled
		if (i !== at) {
			return false;
		}
		
		return inside === '' || (inside === sql[at] && sql[at + 1] !== inside);
	}
	
	/**
	 * The fetch witness: a URL the app asks for. It speaks where its host is one the request itself named, in any
	 * spelling of the same address (Kernel.hostKey()). Whether it spoke
	 */
	fetched(url) {
		return this.#called(url, Armed.FETCH);
	}
	
	/**
	 * The inside witness: a URL the app asked for and its call went out — an answer came, or the request was sent on
	 * a connection. It speaks where the URL's host is one the request itself named and an address inside the site's
	 * own network (Kernel.insideNamed()); a call the app, its client or the site's own check refused never went out,
	 * so a host says this only where it knows. Whether it spoke
	 */
	reached(url) {
		const host = Kernel.urlHost(toBytes(url));
		
		return Kernel.insideNamed(host, this.#ip) && this.#called(url, Armed.INSIDE);
	}
	
	/** `witness` speaks for every mark whose host a URL names, in any spelling of the same address; whether one did */
	#called(url, witness) {
		const host = Kernel.urlHost(toBytes(url));
		const key = host === '' ? '' : Kernel.hostKey(host);
		let spoke = false;
		for (const mark of this.#marks) {
			if (host === '' || (mark.host ?? '') === '' || (mark.host !== host && Kernel.hostKey(mark.host) !== key)) {
				continue;
			}
			this.#say(witness, mark.param);
			spoke = true;
		}
		
		return spoke;
	}
	
	/** the users witness: what the app changed of its users or its sign-up while it served this request */
	user(word) {
		if (Armed.USER_WORDS.includes(word)) {
			this.#say(Armed.USERS, word);
		}
	}
	
	/** a piece of the answer as it goes out, kept up to ANSWER_MAX bytes for answered() */
	heard(given) {
		const room = Armed.ANSWER_MAX - this.#answer.length;
		if (room <= 0 || given === undefined || given === null) {
			return;
		}
		const bytes = Armed.#bytes(given);
		this.#answer += bytes.length > room ? bytes.slice(0, room) : bytes;
	}
	
	/**
	 * The content witness, over what heard() kept and `bytes` after it: the lines of a password file or the
	 * configuration's secret names on a request that carried a path climb or a stream wrapper, a database error's
	 * text on one that carried SQL, and on an HTML answer the request's own markup come back as it was sent
	 */
	answered(html, bytes = '') {
		this.heard(bytes);
		const answer = this.#answer;
		if (answer === '') {
			return;
		}
		if (this.#carries(Armed.MARK_PATH, Armed.MARK_WRAPPER)) {
			if (Armed.PASSWD.test(answer)) {
				this.#say(Armed.CONTENT, Armed.SAW_PASSWD);
			}
			if (answer.includes('DB_PASSWORD') && Armed.SECRET_NAMES.test(answer)) {
				this.#say(Armed.CONTENT, Armed.SAW_SECRETS);
			}
		}
		if (this.#carries(Armed.MARK_SQL, Armed.MARK_SLEEP) && Armed.SQL_ERROR.test(answer)) {
			this.#say(Armed.CONTENT, Armed.SAW_SQL_ERROR);
		}
		for (const mark of html === true ? this.#marks : []) {
			const whole = mark.value.length >= Armed.ECHO_MIN && mark.value.length <= Armed.VALUE_BYTES;
			if (whole && mark.kinds.includes(Armed.MARK_MARKUP) && answer.includes(mark.value)) {
				this.#say(Armed.CONTENT, Armed.SAW_ECHO);
			}
		}
	}
	
	/**
	 * The time witness: the request took `ms` milliseconds, or what passed since it began. It speaks where a value
	 * asked the database to sleep and the request took at least that long
	 */
	took(ms = null) {
		let asked = 0;
		for (const mark of this.#marks) {
			asked = mark.asked > 0 && (asked === 0 || mark.asked < asked) ? mark.asked : asked;
		}
		const spent = ms ?? Math.floor(Date.now() - this.#started);
		if (this.#off === false && asked > 0 && spent >= asked * 1000) {
			this.#signs.set(Armed.TIME, {asked, took_ms: spent});
		}
	}
	
	/** a wait that was not the site's own work (Kernel's hold()), taken off the time the request took */
	waited(ms) {
		this.#started += Math.max(0, ms);
	}
	
	/**
	 * Whether a hold of this request took its place in a minute's count (Kernel's hold()), told once the place is
	 * taken: a request held at both looks is one of the minute's requests, not two
	 */
	placed(counted, taken = false) {
		if (taken) {
			this.#placed = counted;
		}
		
		return this.#placed === counted;
	}
	
	/**
	 * The marks as a held request's question names them: the parameter, the kinds and the value as a question carries
	 * it (Hold.valued()) — no value for a parameter whose name is not a plain one or is a credential's
	 * (Hold.withheld()). `own`, the site's own patterns (Hold.own())
	 */
	asked(own = Hold.OWN_NONE) {
		return this.#marks.map((mark) => {
			const name = mark.param.slice(mark.param.indexOf(':') + 1);
			const shown = name !== '?' && Hold.withheld(name, own.names) === false;
			
			return {param: mark.param, kinds: mark.kinds, ...(mark.role === undefined ? {} : {role: mark.role}),
				...(shown ? {value: Hold.valued(mark.value, own.texts)} : {})};
		});
	}
	
	/**
	 * Whether a question about this request has something to judge: it has no mark, or a mark whose value may be sent
	 * (asked()). `names`, the site's own patterns for a name (Hold.own())
	 */
	askable(names = []) {
		return this.#marks.length === 0 || this.#marks.some((mark) => {
			const name = mark.param.slice(mark.param.indexOf(':') + 1);
			
			return name !== '?' && Hold.withheld(name, names) === false;
		});
	}
	
	spoke() {
		return this.#signs.size > 0;
	}
	
	/** the witnesses that spoke, in WITNESSES' order */
	witnesses() {
		return Armed.WITNESSES.filter((witness) => this.#signs.has(witness));
	}
	
	/** a witness taken back: the caps let its report through no more (Kernel's landed()) */
	drop(witness) {
		this.#signs.delete(witness);
	}
	
	/** what a witness's hourly gate is keyed by beside the address: the parameters it named, or every marked parameter and the words it said */
	keyed(witness) {
		const said = this.#signs.get(witness) ?? [];
		const names = witness === Armed.DATABASE || witness === Armed.FETCH || witness === Armed.INSIDE;
		const params = names ? [] : this.#marks.map((mark) => mark.param);
		const words = witness === Armed.TIME ? [] : said;
		
		return `${witness}|${[...params, ...words].join(',')}`;
	}
	
	/**
	 * What the report says beside its message: the witnesses and their signs, the rules and the marks that armed
	 * the request, who sent it: a caller not signed in, or a signed-in member (`member`), and `late` where it is made
	 * after the answer went out (later()). A parameter's name and closed words only — a role's name is the host's own
	 * word (Facts' roles) — no value, no statement, no answer
	 */
	extra() {
		const signs = {};
		for (const witness of this.witnesses()) {
			signs[witness] = this.#signs.get(witness);
		}
		const marks = this.#marks.map((mark) => ({param: mark.param, kinds: mark.kinds, ...(mark.role === undefined ? {} : {role: mark.role})}));
		
		return {
			witnesses: this.witnesses(),
			signs,
			armed: {rules: this.#rules, marks},
			// an older codesafe takes no report of a signed-in caller: a member's is none to it
			authed: this.#member,
			...(this.#member ? {member: true} : {}),
			...(this.#after ? {late: true} : {}),
		};
	}
}

/**
 * Hold and ask: the words, the caps and the signature of the question a kernel puts to codesafe about an armed
 * request before the app runs it (Kernel's hold()). The answer holds for the bytes of one question alone
 */
export class Hold {
	/** the report's kind */
	static KIND = 'shield_hold';
	/** the report's message where nothing was asked, and where a question went out */
	static MESSAGE_WOULD = 'shield would hold a request';
	static MESSAGE_HELD = 'shield held a request';
	/** the states a report names: not asked, asked and refused, asked and passed, asked without a valid answer */
	static WOULD = 'would';
	static REFUSED = 'refused';
	static PASSED = 'passed';
	static FAILED = 'failed';
	/** why a request would be held: it changes state, its path names a script of its own */
	static WHY_METHOD = 'method';
	static WHY_SCRIPT = 'script';
	/** the methods that change state */
	static METHODS = Object.freeze(['POST', 'PUT', 'PATCH', 'DELETE']);
	/** the script every route of a site runs through: a request to it names no script of its own */
	static FRONT = 'index.php';
	/** the door's path for the question, under the instance's URL */
	static DOOR = '/api/v1/shield/hold';
	/** what the answer's key is derived from the project's key with */
	static KEY_LABEL = 'codesafe-shield-hold-v1';
	/** the question's format */
	static VERSION = 1;
	/** the two verdicts an answer may hold */
	static REFUSE = 'refuse';
	static PASS = 'pass';
	/** the seconds a process asks nothing after a question that got no valid answer */
	static OFF = 60;
	/** the environment's names for a proxy, as curl and Node read them */
	static PROXY_NAMES = ['http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY'];
	
	/** whether the environment names a proxy, whether or not this Node was started to go through it */
	static proxied(environment = globalThis.process?.env ?? {}) {
		return Hold.PROXY_NAMES.some((name) => String(environment[name] ?? '') !== '');
	}
	
	/**
	 * The addresses of this machine a URL's host stands for, in the order a connection is tried: `localhost` is
	 * 127.0.0.1 and then `::1`, an address in 127.0.0.0/8 or `::1` is itself. None for any other host: the kernel
	 * asks no resolver what a name is
	 */
	static machine(host) {
		const name = String(host).toLowerCase();
		if (name === 'localhost') {
			return ['127.0.0.1', '::1'];
		}
		if (name === '[::1]') {
			return ['::1'];
		}
		
		return /^127(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(name) ? [name] : [];
	}
	
	/**
	 * For a console URL that names no TLS: whether its host is this machine's own, written as `localhost`, an address
	 * in 127.0.0.0/8 or `::1`. Null for a URL that names TLS, false too for what is no URL
	 */
	static local(url) {
		let parts = null;
		try {
			parts = new URL(String(url));
		} catch {
			return false;
		}
		if (parts.protocol !== 'http:') {
			return parts.protocol === 'https:' ? null : false;
		}
		
		return Hold.machine(parts.hostname).length > 0;
	}
	
	/**
	 * Where a question to the console at `url` connects: {tls, port, hosts, name}. Under TLS the URL's host, by its
	 * name; in the clear the addresses of this machine its host stands for (machine()). `name` is what the TLS greeting
	 * calls the console, for a server of several names to pick its certificate by: the host, or null where the host is
	 * an address, which is no name there. Null where nothing may be sent: what is no URL, another scheme, http:// to
	 * another host
	 */
	static wayTo(url) {
		let parts = null;
		try {
			parts = new URL(String(url));
		} catch {
			return null;
		}
		const tls = parts.protocol === 'https:';
		const clear = parts.protocol === 'http:' ? Hold.machine(parts.hostname) : [];
		const hosts = tls ? [parts.hostname.replace(/^\[|\]$/g, '')] : clear;
		
		if (hosts.length === 0) {
			return null;
		}
		
		return {tls, port: Number(parts.port) || (tls ? 443 : 80), hosts, name: isIP(hosts[0]) === 0 ? hosts[0] : null};
	}
	
	/**
	 * The question as the bytes of one HTTP/1.1 request to `target`, a URL. Null where a header cannot be written as
	 * one line: nothing is sent then
	 */
	static requestOf(target, headers, body) {
		const sent = Buffer.from(body);
		const lines = [`POST ${target.pathname}${target.search} HTTP/1.1`, `Host: ${target.host}`];
		for (const [name, value] of Object.entries({...headers, 'Content-Length': sent.length})) {
			if (/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name) === false || /^[\t\x20-\x7e\x80-\xff]*$/.test(String(value)) === false) {
				return null;
			}
			lines.push(`${name}: ${value}`);
		}
		
		return Buffer.concat([Buffer.from(`${lines.join('\r\n')}\r\n\r\n`, 'latin1'), sent]);
	}
	
	/**
	 * The door's answer in the bytes a connection gave so far: {status, body, kept}. Interim answers (1xx) are passed
	 * over. A status other than 200 is said at once, without a body. The body of a 200 ends where its length says,
	 * after its last chunk, or with the connection where neither is stated; past ANSWER_MAX bytes it is '' and no more
	 * is read. `kept`: the connection can carry another question (HTTP/1.1, a stated end, nothing after it, not said
	 * to close). Null while the answer is not whole and the connection has not `ended`; status 0 for what is no whole
	 * answer
	 */
	static answerOf(bytes, ended) {
		const none = {status: 0, body: '', kept: false};
		const long = {status: 200, body: '', kept: false};
		const wait = ended ? none : null;
		let at = 0;
		let head = [];
		do {
			const end = bytes.indexOf('\r\n\r\n', at);
			if (end < 0) {
				return wait;
			}
			head = bytes.toString('latin1', at, end).split('\r\n');
			at = end + 4;
		} while (/^HTTP\/1\.[01] 1\d\d(?: |$)/.test(head[0]));
		const first = /^HTTP\/1\.([01]) (\d{3})(?: |$)/.exec(head[0]);
		if (first === null) {
			return none;
		}
		if (first[2] !== '200') {
			return {status: Number(first[2]), body: '', kept: false};
		}
		const said = new Map();
		for (const field of head.slice(1)) {
			const colon = field.indexOf(':');
			if (colon < 1) {
				return none;
			}
			said.set(field.slice(0, colon).toLowerCase(), field.slice(colon + 1).trim().toLowerCase());
		}
		const persists = first[1] === '1' && said.get('connection') !== 'close';
		const whole = (body, end) => ({status: 200, body: new TextDecoder().decode(body), kept: persists && end === bytes.length});
		if (said.get('transfer-encoding') === 'chunked') {
			const pieces = [];
			let length = 0;
			for (;;) {
				const stop = bytes.indexOf('\r\n', at);
				if (stop < 0) {
					return wait;
				}
				// a chunk's size in hex; what follows a `;` is an extension, read by nobody
				const size = /^([0-9a-f]{1,8})[ \t]*(?:;.*)?$/i.exec(bytes.toString('latin1', at, stop));
				if (size === null) {
					return none;
				}
				const bytesOf = parseInt(size[1], 16);
				at = stop + 2;
				if (bytesOf === 0) {
					break;
				}
				length += bytesOf;
				if (length > Hold.ANSWER_MAX) {
					return long;
				}
				if (bytes.length < at + bytesOf + 2) {
					return wait;
				}
				if (bytes[at + bytesOf] !== 13 || bytes[at + bytesOf + 1] !== 10) {
					return none;
				}
				pieces.push(bytes.subarray(at, at + bytesOf));
				at += bytesOf + 2;
			}
			// after the last chunk: trailer lines, up to an empty one
			for (;;) {
				const stop = bytes.indexOf('\r\n', at);
				if (stop < 0) {
					return wait;
				}
				const empty = stop === at;
				at = stop + 2;
				if (empty) {
					return whole(Buffer.concat(pieces), at);
				}
			}
		}
		if (said.has('content-length') && said.has('transfer-encoding') === false) {
			if (/^\d{1,9}$/.test(said.get('content-length')) === false) {
				return none;
			}
			const length = Number(said.get('content-length'));
			if (length > Hold.ANSWER_MAX) {
				return long;
			}
			
			return bytes.length < at + length ? wait : whole(bytes.subarray(at, at + length), at + length);
		}
		if (bytes.length - at > Hold.ANSWER_MAX) {
			return long;
		}
		
		return ended ? {status: 200, body: new TextDecoder().decode(bytes.subarray(at)), kept: false} : null;
	}
	/** the bytes of a question at most; of its URI, user agent, method and each value */
	static QUESTION_MAX = 16384;
	static URI_MAX = 2048;
	static UA_MAX = 512;
	static METHOD_MAX = 16;
	static VALUE_MAX = 200;
	/** the bytes of an answer at most: a longer one is no answer */
	static ANSWER_MAX = 4096;
	/** the bytes read of one answer at most, its head and its framing with it */
	static READ_MAX = 65536;
	/** the milliseconds a quiet connection is kept for the next question */
	static KEPT_MS = 4000;
	/** the bytes of a request's URI the question's reduction reads: what lies past them is not sent */
	static URI_READ = 8192;
	/** what stands where a part of the URI is not sent */
	static REDACTED = '[redacted]';
	/** how often an escaped name or value is decoded, and how deep a URL inside a value is read */
	static NESTED_MAX = 3;
	/**
	 * The names a sender takes out of a report's URL beside Kernel.SECRET_NAME, in a path's segment and a query's
	 * parameter alike: `auth` as a word, a session's id, an account's number, a one-time code's name in one word
	 * (`otpcodes`)
	 */
	static NAME_MORE = /(?<![a-z])auth(?![a-z])|sess[-_]id|(?:account|acct)[-_]?(?:num|no)|(?<![a-z0-9])(?:otp|totp|mfa|2fa)codes?(?![a-z0-9])/i;
	/** and in a query's parameter alone: a name that holds `key`, and `auth` at a word's end (`oauth`) */
	static QUERY_MORE = /key|auth(?![a-z])/i;
	/**
	 * The names under which a marked value is a credential's to a sender beside Kernel.SECRET_NAME: `auth` at a word's
	 * end, a session's id, an account's number, a one-time code's name in one word, and a name that holds `key` — the
	 * search word `keyword` apart, whose value is judged
	 */
	static VALUE_NAME = /auth(?![a-z])|sess[-_]id|(?:account|acct)[-_]?(?:num|no)|(?<![a-z0-9])(?:otp|totp|mfa|2fa)codes?(?![a-z0-9])|key(?!words?(?![a-z]))/i;
	/** what stands in a text between a credential's name and its value: the name's end, a quote, `:`, `=` or `=>`, an auth scheme */
	static PAIR_BETWEEN = '[A-Za-z0-9_.\\-\\[\\]]{0,24}["\']?[ \\t\\r\\n]*(?:=>|[:=])[ \\t\\r\\n]*["\']?(?:(?:bearer|basic|token|digest)[ \\t\\r\\n]+)?';
	/** and that value: up to the punctuation or the white space that ends it */
	static PAIR_VALUE = '[^"\' \\t\\r\\n,;)&}>\\\\]{1,512}';
	/** a run of a marked value that may be a URL or a query: it holds `=` and no white space, quote, `<` or `>` */
	static VALUE_RUN = /[^\x00-\x20"'<>=]*=[^\x00-\x20"'<>]*/g;
	/** where the sender beside this file leaves its patterns for a kernel built without `own` */
	static OWN_SHARED = Symbol.for('ovos.codesafe.own');
	/** no pattern of a site's own */
	static OWN_NONE = Object.freeze({names: Object.freeze([]), texts: Object.freeze([])});
	/** the patterns of a site's own a question reads at most, of each kind: more is taken for a fault */
	static OWN_MAX = 64;
	/** the milliseconds the site's own patterns may take over one question: past them it is not asked */
	static OWN_MS = 50;
	/** the short words that name a credential as a parameter and are a route's own words as a segment */
	static PATH_PLAIN = /^(?:key|code|sig|pin|hash)$/i;
	/** a path's segment that may be a generated token (looksSecret()) */
	static TOKEN_SEGMENT = /^[A-Za-z0-9_.-]{20,}$/;
	/** a segment ending so names a built asset or a media file, which is fetched without a credential */
	static ASSET = /\.(?:js|mjs|cjs|jsx|ts|tsx|css|scss|less|map|wasm|woff2?|ttf|otf|eot|svg|png|jpe?g|gif|webp|avif|ico|bmp|mp3|mp4|webm|ogg|wav)$/i;
	/** one well-formed UTF-8 character, or a byte that is part of none */
	static UTF8 = new RegExp('([\\x00-\\x7f]|[\\xc2-\\xdf][\\x80-\\xbf]|\\xe0[\\xa0-\\xbf][\\x80-\\xbf]|[\\xe1-\\xec\\xee\\xef][\\x80-\\xbf]{2}|\\xed[\\x80-\\x9f][\\x80-\\xbf]|\\xf0[\\x90-\\xbf][\\x80-\\xbf]{2}|[\\xf1-\\xf3][\\x80-\\xbf]{3}|\\xf4[\\x80-\\x8f][\\x80-\\xbf]{2})|[\\x80-\\xff]', 'g');
	
	/** the key an answer is signed under, from the project's key; '' for none */
	static key(apiKey) {
		return apiKey === '' ? '' : createHmac('sha256', apiKey).update(Hold.KEY_LABEL).digest('hex');
	}
	
	/** the signature of a verdict for one question: over the hash of the question's bytes and the verdict */
	static sign(holdKey, question, verdict) {
		const hash = createHash('sha256').update(question, 'utf8').digest('hex');
		
		return createHmac('sha256', holdKey).update(`${hash}\n${verdict}`).digest('hex');
	}
	
	/**
	 * The verdict an answer holds for this question, REFUSE or PASS: status 200, a JSON object of at most ANSWER_MAX
	 * bytes, one of the two words and a signature that verifies, compared in constant time. Null for anything else
	 */
	static verdictOf(holdKey, question, status, answer) {
		if (holdKey === '' || status !== 200 || typeof answer !== 'string' || Buffer.byteLength(answer, 'utf8') > Hold.ANSWER_MAX) {
			return null;
		}
		let said = null;
		try {
			said = JSON.parse(answer);
		} catch {
			return null;
		}
		const verdict = said?.verdict;
		const sig = said?.sig;
		if (Array.isArray(said) || (verdict !== Hold.REFUSE && verdict !== Hold.PASS) || typeof sig !== 'string') {
			return null;
		}
		const expected = Buffer.from(Hold.sign(holdKey, question, verdict), 'latin1');
		const given = Buffer.from(sig, 'latin1');
		
		return given.length === expected.length && timingSafeEqual(given, expected) ? verdict : null;
	}
	
	/**
	 * Bytes as the UTF-8 text a question carries: every byte that is part of no well-formed character reads U+FFFD, one
	 * for each such byte. The PHP twin's Hold::text(), byte for byte
	 */
	static text(bytes) {
		const given = String(bytes);
		if (/^[\x00-\x7f]*$/.test(given)) {
			return given;
		}
		
		return fromBytes(given.replace(Hold.UTF8, (byte, character) => character ?? '\xef\xbf\xbd'));
	}
	
	/**
	 * The URI a question carries: the request's as sent, in origin form, its first URI_READ bytes, without what a
	 * sender takes out of a report's URL (#taken()). Nothing is decoded and written back: a part stays byte for byte
	 * or reads REDACTED. An e-mail address and a user's name stay. Then every byte that is no printable ASCII is
	 * written as its escape, and the whole is cut to URI_MAX bytes. The PHP twin's Hold::reduced(), byte for byte
	 */
	static reduced(bytes, own = Hold.OWN_NONE) {
		const uri = Facts.originForm((String(bytes) || '/').slice(0, Hold.URI_READ));
		// asked of the URI as sent: a name the kernel's own rule takes out is still a name to the site's
		const taken = own.names.length === 0 ? Hold.#taken(uri, 0) : [...Hold.#taken(uri, 0), ...Hold.#ownTaken(uri, own.names)];
		const kept = Hold.#ownCut(Hold.#without(uri, taken), own.texts);
		const escaped = kept.replace(/[^\x21-\x7e]/g, (byte) => {
			const hex = byte.charCodeAt(0).toString(16).toUpperCase();
			
			return `%${hex.padStart(2, '0')}`;
		});
		
		return escaped.slice(0, Hold.URI_MAX);
	}
	
	/** a text without the parts taken out of it: each reads REDACTED */
	static #without(text, taken) {
		let kept = '';
		let at = 0;
		for (const [start, end] of taken.sort((one, other) => one[0] - other[0] || one[1] - other[1])) {
			// a part that begins inside the one before it, or where that one ends, is the same gap
			if (start > at) {
				kept += text.slice(at, start) + Hold.REDACTED;
			}
			at = Math.max(at, end);
		}
		
		return kept + text.slice(at);
	}
	
	/**
	 * Whether a marked value under this name is not sent: a secret's name to the kernel (Kernel.SECRET_NAME), a
	 * credential's to a sender (VALUE_NAME) or one of the site's own (`names`, own()), asked of the whole name and of
	 * each part of it between `[`, `]` and `.`
	 */
	static withheld(name, names = []) {
		return [name, ...name.split(/[[\].]+/)].some((part) => {
			// the bytes around a name that are no printable ASCII hide it from neither kernel
			const read = part.replace(/^[^\x21-\x7e]+|[^\x21-\x7e]+$/g, '');
			
			return Kernel.SECRET_NAME.test(read) || Hold.VALUE_NAME.test(read) || Hold.#ownNamed(read, names);
		});
	}
	
	/**
	 * A marked value as a question carries it, read from its first Armed.VALUE_BYTES bytes. Each run of it without white
	 * space, a quote, `<` or `>` that holds `=` is read as a URL (it holds a `?`) or as a query, and what a reduction
	 * takes out of one (#taken()) reads REDACTED; so does the value of a pair written otherwise under a credential's
	 * name (PAIR_BETWEEN) and every match of the site's own patterns (`texts`, own()). Every other byte stays. Then its
	 * first VALUE_MAX bytes, as text() reads them. The PHP twin's Hold::valued(), byte for byte
	 */
	static valued(bytes, texts = []) {
		const names = `${Kernel.SECRET_NAME.source}|${Hold.VALUE_NAME.source}`;
		const pair = new RegExp(`((?:${names})${Hold.PAIR_BETWEEN})${Hold.PAIR_VALUE}`, 'gi');
		const value = String(bytes).slice(0, Armed.VALUE_BYTES)
			.replace(Hold.VALUE_RUN, (run) => Hold.#runReduced(run))
			.replace(pair, (found, before) => before + Hold.REDACTED);
		
		return Hold.text(Hold.#ownCut(value, texts).slice(0, Hold.VALUE_MAX));
	}
	
	/** one run of a marked value that holds `=` (VALUE_RUN), without what a reduction takes out of a URL */
	static #runReduced(run) {
		// a query is read as a URL's: behind a `?` of its own, which is taken off again
		const query = run.includes('?') === false;
		const read = query ? `?${run}` : run;
		const kept = Hold.#without(read, Hold.#taken(read, 0));
		
		return query ? kept.slice(1) : kept;
	}
	
	/**
	 * A site's own patterns as a question reads them, from what its host handed over: `names`, asked of a parameter's
	 * name, and `texts`, whose every match goes. Throws where that is anything but two lists of at most OWN_MAX
	 * regular expressions: the question is then not asked
	 */
	static own(given) {
		if (given === null || typeof given !== 'object' || Array.isArray(given)) {
			throw new TypeError('no list of patterns');
		}
		const own = {};
		for (const kind of Object.keys(Hold.OWN_NONE)) {
			const patterns = given[kind] ?? [];
			if (Array.isArray(patterns) === false || patterns.length > Hold.OWN_MAX || patterns.some((pattern) => pattern instanceof RegExp === false)) {
				throw new TypeError(`${kind} is no list of at most ${Hold.OWN_MAX} patterns`);
			}
			own[kind] = [...patterns];
		}
		
		return own;
	}
	
	/**
	 * Work that runs a site's own patterns, given OWN_MS for all of it: what it returns, or a throw where it ran
	 * longer. A regular expression cannot be stopped from inside; the timer of a context of its own can
	 */
	static bounded(work) {
		const context = createContext({work, out: null});
		runInContext('out = work()', context, {timeout: Hold.OWN_MS});
		
		return context.out;
	}
	
	/** whether one of the site's own patterns for a name matches this one, as it stands or without the bytes around it that are no printable ASCII */
	static #ownNamed(name, names) {
		const read = [...new Set([name, name.replace(/^[^\x21-\x7e]+|[^\x21-\x7e]+$/g, '')])].map((one) => Hold.#ownText(one));
		
		return names.some((pattern) => read.some((one) => new RegExp(pattern.source, pattern.flags.replace(/[gy]/g, '')).test(one)));
	}
	
	/** bytes as the text a site's pattern is written for: the characters where they are well-formed UTF-8, else the bytes */
	static #ownText(bytes) {
		const text = fromBytes(bytes);
		
		return toBytes(text) === bytes ? text : bytes;
	}
	
	/** a text with every match of the site's own patterns for a text reading REDACTED */
	static #ownCut(bytes, texts) {
		if (texts.length === 0) {
			return bytes;
		}
		const read = Hold.#ownText(bytes);
		const cut = texts.reduce(
			(text, pattern) => text.replace(new RegExp(pattern.source, pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`), () => Hold.REDACTED),
			read,
		);
		
		return read === bytes ? cut : toBytes(cut);
	}
	
	/**
	 * The parts of a URL that the site's own patterns for a name take out: the value of a pair behind
	 * `?`, `&` or `#` under such a name, as sent or decoded once, and the path's segment after a segment under such a
	 * name
	 */
	static #ownTaken(url, names) {
		const taken = [];
		const asked = url.indexOf('?');
		let start = 0;
		let before = '';
		for (const segment of (asked === -1 ? url : url.slice(0, asked)).split('/')) {
			if (segment !== '' && before !== '' && Hold.#ownNamed(Facts.decodeOnce(before), names)) {
				taken.push([start, start + segment.length]);
			}
			before = segment;
			start += segment.length + 1;
		}
		// a name runs from a `?`, `&` or `#`, and from the last `?` in it too: `&a?name=` names both
		for (const pair of [...url.matchAll(/[?&#]([^=&#]*)=([^&#]+)/g), ...url.matchAll(/\?([^=&#?]*)=([^&#]+)/g)]) {
			if (Hold.#ownNamed(pair[1], names) || Hold.#ownNamed(Facts.decodeOnce(pair[1]), names)) {
				const from = pair.index + pair[1].length + 2;
				taken.push([from, from + pair[2].length]);
			}
		}
		
		return taken;
	}
	
	/**
	 * The parts of a URL a reduction takes out, each from an offset up to another, as any sender's reading finds them.
	 * In the path, which a sender ends at the first `?`: the segment after one that names a secret, and a segment but
	 * the first shaped like a token, up to a `#` in it. From the first `?`, `#` or `&` on, what stands between two `&`
	 * as one pair: the value under a secret's name, and a value or a name that holds such a part as a URL of its own,
	 * with what follows it up to the next `&`. And what stands between two `&` or `#` as one pair: the value under a
	 * secret's name
	 */
	static #taken(url, depth) {
		const taken = [];
		const asked = url.indexOf('?');
		let start = 0;
		let before = '';
		(asked === -1 ? url : url.slice(0, asked)).split('/').forEach((segment, at) => {
			const mark = segment.indexOf('#');
			const token = mark === -1 ? segment.length : mark;
			if (segment !== '' && before !== '' && Hold.#named(before, false)) {
				taken.push([start, start + segment.length]);
			} else if (at > 0 && Hold.#tokenLike(segment.slice(0, token))) {
				taken.push([start, start + token]);
			}
			before = segment;
			start += segment.length + 1;
		});
		const opened = url.search(/[?#&]/);
		start = opened === -1 ? url.length + 1 : opened + 1;
		const whole = url.slice(1);
		for (const group of start > url.length ? [] : url.slice(start).split('&')) {
			const end = start + group.length;
			const from = Hold.#pairTaken(group, depth, whole);
			if (from !== null && start + from < end) {
				taken.push([start + from, end]);
			}
			start = end + 1;
		}
		for (const pair of url.matchAll(/[?&#]([^=&#]*)=([^&#]+)/g)) {
			if (Hold.#named(pair[1], true)) {
				const from = pair.index + pair[1].length + 2;
				taken.push([from, from + pair[2].length]);
			}
		}
		
		return taken;
	}
	
	/**
	 * From where one pair is taken out: 0 where its name holds what a reduction takes out (an encoded `=`, a path),
	 * behind its `=` where the name is a secret's or the value holds such a thing; null for a pair that stays. A name
	 * that is `whole`, the text this reading began with behind its first character, is being read as a URL already
	 */
	static #pairTaken(pair, depth, whole) {
		const at = pair.indexOf('=');
		const name = at === -1 ? pair : pair.slice(0, at);
		if (name !== whole && Hold.#holds(name, depth)) {
			return 0;
		}
		if (at === -1) {
			return null;
		}
		
		return Hold.#named(name, true) || Hold.#holds(pair.slice(at + 1), depth) ? at + 1 : null;
	}
	
	/**
	 * Whether a name or a value holds what a reduction takes out, read as decoded and as a query without its `?`. Past
	 * NESTED_MAX levels whatever could hold a pair or a path is taken to
	 */
	static #holds(text, depth) {
		const read = Hold.#stages(text).at(-1);
		if (/[/=]/.test(read) === false) {
			return false;
		}
		
		return depth >= Hold.NESTED_MAX || Hold.#taken(`&${read}`, depth + 1).length > 0;
	}
	
	/** a text as sent and after each decoding that still changes it, NESTED_MAX of them at most */
	static #stages(text) {
		const stages = [text];
		for (let round = 0; round < Hold.NESTED_MAX; round++) {
			const next = Facts.decodeOnce(text);
			if (next === text) {
				break;
			}
			stages.push(next);
			text = next;
		}
		
		return stages;
	}
	
	/**
	 * Whether a name is a secret's to a sender, as sent or at any decoding. It is read without the bytes that are no
	 * printable ASCII: none at its ends, a `_` for a run of them inside. A parameter's name by Kernel.secretName(),
	 * NAME_MORE and QUERY_MORE, whole and from its last `?` on; a path's segment by Kernel.SECRET_NAME and NAME_MORE,
	 * unless it is a word of PATH_PLAIN
	 */
	static #named(name, query) {
		return Hold.#stages(name).some((stage) => {
			const read = stage.replace(/[^\x21-\x7e]+/g, '_').replace(/^_+|_+$/g, '');
			if (Hold.NAME_MORE.test(read)) {
				return true;
			}
			const asked = Math.max(read.lastIndexOf('?'), 0);
			const last = read.slice(asked).replace(/^[?_]+|[?_]+$/g, '');
			
			return query
				? Kernel.secretName(read) || Kernel.secretName(last) || Hold.QUERY_MORE.test(read)
				: Kernel.SECRET_NAME.test(read) && Hold.PATH_PLAIN.test(read) === false;
		});
	}
	
	/** whether a segment as sent is shaped like a generated token; one line end after it hides none */
	static #tokenLike(segment) {
		const token = segment.endsWith('\n') ? segment.slice(0, -1) : segment;
		
		return Hold.TOKEN_SEGMENT.test(token) && Hold.looksSecret(token);
	}
	
	/**
	 * Whether a segment of TOKEN_SEGMENT's characters is a generated token and no slug, by the senders' rule: a JWT, a
	 * UUID, 24 hex digits or more; else, unless it names an asset, 24 characters or more with a digit and one run
	 * between `-`, `_` and `.` of 16 with a capital or of 32
	 */
	static looksSecret(segment) {
		if (/^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(segment)
			|| /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(segment)
			|| /^[0-9a-f]{24,}$/i.test(segment)) {
			return true;
		}
		if (Hold.ASSET.test(segment) || segment.length < 24) {
			return false;
		}
		const longest = Math.max(...segment.split(/[-_.]+/).map((run) => run.length));
		if (/[0-9]/.test(segment) === false) {
			return false;
		}
		
		return longest >= 32 || (longest >= 16 && /[A-Z]/.test(segment));
	}
	
	/**
	 * The question's body: the request's method, its URI as reduced() leaves it, the address and the user agent, why
	 * it is held and what armed it (Armed's asked()), every text as text() reads it, the URI without what the site's
	 * own patterns take out (`own`, own()), and `member` where a signed-in caller who is no staff sent it (Armed's
	 * member()). Throws where one of those patterns does not run
	 */
	static question(facts, why, armed, nonce, now, own = Hold.OWN_NONE, member = false) {
		return JSON.stringify({
			v: Hold.VERSION,
			nonce,
			at: now,
			method: Hold.text(Facts.bytes(facts.method).slice(0, Hold.METHOD_MAX)),
			uri: Hold.reduced(facts.sentUri(), own),
			ip: facts.ip,
			ua: Hold.text(String(facts.ua).slice(0, Hold.UA_MAX)),
			why,
			armed,
			...(member === true ? {member: true} : {}),
		});
	}
}
