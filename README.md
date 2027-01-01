<p align="center">
	<img src="docs/header.png" alt="ovos codesafe — the Node.js client: from the first threat to the verified patch" width="940">
</p>

# ovos codesafe for Node.js

[ovos codesafe](https://ovos.github.io/codesafe/) works around the clock, end to end: it detects the attacks on your service and the errors in your code, shields against the attack pattern while the fix ships, and proves the fix held. Built for a time when AI writes the exploits.

This package connects a Node.js service to codesafe. It judges each request against codesafe's Shield rules before your routes run, and reports what the service sees: attack probes and failed logins, the npm packages it runs, and the errors in its code. You get **your own codesafe instance** — run for you by ovos, or set up on your own infrastructure for larger organisations. **The package is the client, and it is free** — MIT, zero dependencies, no telemetry of its own. [Talk to us](#talk-to-us) about getting an instance, or [try the live demo](https://codesafe-demo.ovos.at/) first.

- **Reports** errors, 404s, security events (failed logins, permission denials), per-minute traffic counters
  and the installed npm packages (for the CVE sensor).
- **Shield**: pulls the project's rules from codesafe and judges each request in the process, as a Koa or
  Express middleware. It observes by default and blocks only where the host says so.
- **Zero dependencies.** Three ES modules with their TypeScript declarations; nothing is installed beside them.
- **Never breaks the host.** Every failure is swallowed, and the Shield fails open: without a ruleset, or on
  anything thrown, the request passes.

The same rules are judged the same way by the PHP kernel in
[ovos/php-library](https://github.com/ovos/php-library) and the
[WordPress plugin](https://github.com/ovos/codesafe-client-wordpress).

## Contents

- [Status](#status) · [Requirements](#requirements) · [Reporting errors](#reporting-errors) · [The Shield](#the-shield)
- [TypeScript](#typescript) · [What leaves the process](#what-leaves-the-process) · [Development](#development)
- [Talk to us](#talk-to-us) · [License](#license)

## Status

1.0.10 is the current version; [CHANGELOG.md](CHANGELOG.md) says what each version holds. A version is released
as a tag of this repository and not on the npm registry: install it with
`npm install github:ovos/codesafe-client-node#v1.0.10`.

## Requirements

- Node.js 18 or newer. The modules are ES modules; a CommonJS host can `require()` them from Node 22.12.
- A codesafe instance and a project's API key.

## Reporting errors

```js
import {init, captureException, contextFromRequest} from '@ovos-media/codesafe-client';

init({
	url: 'https://codesafe.example',   // the codesafe instance
	key: process.env.CODESAFE_KEY,     // the project's API key (a secret)
	release: process.env.RELEASE,      // optional: git sha or version
	entry: 'web',                      // how the process is entered: web (default), worker, cli
});

// in a request handler: the request's fields become searchable in codesafe
captureException(error, {...contextFromRequest(req), userId: user.id});
```

`init()` hooks `uncaughtException` and `unhandledRejection` unless told not to (`handleUncaught: false`,
`handleRejections: false`, for a host whose own crash reporter owns the exit). Without `url` and `key` the
client stays off.

Beside `captureException` and `captureMessage`:

| Call | What it reports |
|---|---|
| `report404(path, extra)` | a request that matched no route, as an access event and not an error |
| `reportRefusal(kind, message, extra)` | a refusal the app made on purpose: `auth_failure`, `csrf_reject`, `permission_denied`, `rate_limited` …; and an account's own life: `account_created` for a sign-up a person completed, `password_reset` for a reset that went through |
| `reportRefused(request, response, userId)` | a 403 the app answered a signed-in user, by the request it refused; the middlewares `koaRefusals({user})` and `expressRefusals({user})` call it for every answer |
| `observeRequest({status, method, route, authed})` | one finished response, counted into per-minute traffic counters (`init({rollups: true})`) |
| `observeLogin(ok)` | one login, `true` for one that worked and `false` for one the app refused, counted into the same counters: two numbers a minute, no account and no address |
| `announceRelease(release, options)` | a deploy |
| `flush(timeoutMs)` | resolves when the reports on the wire have settled, before a `process.exit()` |

`logLevel` is the least severe priority that is sent, 4 (WARNING) unless `init()` says otherwise. A caller who hangs
up amid a request's body (an error of type `request.aborted`) is taken at INFO, so it is sent only with
`logLevel: 6`, and codesafe makes no issue of an INFO event unless the project is set to.

A service that runs compiled code is reported at its source. Where a build wrote a map beside a compiled file
(`build/x.js.map` beside `build/x.js`), the event names the source's file and line, the lines under the frame are
the source's, and the stack's first 20 frames read `at run (/app/src/x.ts:27:9) [was x.js:39:15]`. Only that map
is read: no `sourceMappingURL` comment is followed, no inline map decoded and nothing fetched.
`init({sourceMaps: false})` switches it off; unset, it follows `sourceContext`. A service started with
`--enable-source-maps` needs none of it.

Where one project's application is several deployables, an API beside an upload service, each with a lock file of
its own, name each one: `init({service: 'upload'})`. codesafe then keeps each one's package list beside the
others' and checks all of them for vulnerable versions; without a name the lists of two services replace each
other. Lower-case letters, digits, `-` and `_`, 32 at most.

Every option and call is documented at the top of [`codesafe-client.mjs`](codesafe-client.mjs).

## The Shield

```js
import * as codesafe from '@ovos-media/codesafe-client';
import {Kernel, Store, Consent, koaShield} from '@ovos-media/codesafe-client/shield';

const kernel = new Kernel({
	url: 'https://codesafe.example',
	key: process.env.CODESAFE_KEY,
	store: new Store('/var/cache/app/shield.json'),   // the ruleset, cached between restarts
	report: (kind, message, extra) => codesafe.reportRefusal(kind, message, extra),
});
// read on every request: detect = observe, enforce = block where a rule is set to block
const consent = () => new Consent({detect: true, enforce: false});

app.use(koaShield(kernel, {
	consent,
	ip: (ctx) => codesafe.clientAddress(ctx.req),     // behind a proxy: never ctx.ip
	authed: (ctx) => Boolean(ctx.state.user),         // who is signed in
}));
kernel.schedule(consent);                             // pulls the rules every minute
```

Mount it before the routes and after the session or token middleware. `expressShield` is the same for
Express. A host in front of WordPress also loads `@ovos-media/codesafe-client/shield-wordpress` and passes
`platforms: [wordpress]` to the kernel. The header of [`shield.mjs`](shield.mjs) describes the rule grammar,
the limits and what the kernel does when codesafe cannot be reached.

The store is the file the kernel keeps the pulled rules in, so a start without codesafe still has them. In
containers, name a path on a volume that outlives the container. A store in the container's own file system, its
temp folder included, is gone with the container, and a container that starts while codesafe cannot be reached
then runs without any rules, a person's blocks and the virtual patches included, until its first pull succeeds.
Several containers may name the same path on a volume they all mount: one that starts then reads the rules
another one pulled. They have to run as the same user, since the kernel reads only a file that its own user owns
and nobody else can write; another user's file reads as no store.

### Who runs the app

`authed` says who is signed in. Two more answers are optional, and without them the Shield judges as it does
with `authed` alone:

```js
app.use(koaShield(kernel, {
	consent,
	authed: (ctx) => Boolean(ctx.state.user),
	staff: (ctx) => ctx.state.user?.isStaff === true,   // one of the people who run the app
	roles: ['admin', 'owner'],                          // the roles that carry an administrator's rights
}));
```

- `staff` says whether the signed-in user is one of the people who run the app. A signed-in user it answers
  `false` for is judged as a caller who is not signed in is: where anybody may register, an account proves
  nothing. Only a boolean counts, and without `staff` every signed-in user is trusted.
- `roles` names the roles that carry an administrator's rights, 16 at most. A request that asks for one, as a
  value or as a key, is marked, and codesafe can hold and judge such a request before the app answers it.

### An app that learns its caller inside its routes

Where a router reads the session, a resolver checks the token or each route parses its own body, mount the
Shield first with `later: true` and have the request judged again where the caller is known:

```js
app.use(koaShield(kernel, {consent, later: true}));
// … session, body parser, router …
router.use(koaShieldLater({
	authed: (ctx) => ctx.state.user != null,
	staff: (ctx) => ctx.state.user?.isStaff === true,
}));
```

The first look refuses what needs no caller. The second judges the request again with the caller and the body
the app parsed; a rate rule counts the request once for both. `expressShieldLater()` is the same for Express.
An app without such a place calls `shieldAgain(ctx, {authed, staff})` itself: it answers `true` where the
request was refused and the app must stop, `false` where it goes on, and a promise of one of the two where
codesafe is asked first. A route that never looks again is only watched: with `later: true` and no second
look the Shield protects less than with `authed` on the first.

The second look does not ask what became of the answer. A caller who sends a request and hangs up ends no chain
in a Node app, so that caller's request is judged as one whose caller waits, and a refusal ends it though nobody
reads the answer. This comes with 1.0.3: a host that judges twice enforces only from that version on.

The first look can be told which requests are nobody's who is signed in. `credential` answers whether the request
carries anything the app could sign its caller in by, before any of it is checked:

```js
app.use(koaShield(kernel, {
	consent,
	later: true,
	credential: (ctx) => Boolean(ctx.get('authorization') || ctx.cookies.get('session')),
}));
```

A request it answers `false` for is judged at the first look as a visitor's: a listed address and a rule for
visitors refuse it there, before any route, which covers the routes that answer 401 without asking for the second
look and the paths no route takes. Only `false` says so; any other answer leaves the caller to the second look.

An app whose sign-in form is on its home page cannot name `/` among the project's sign-in paths, since codesafe
refuses that one. Let `credential` answer `true` for the path `/` alone: that leaves the page to the second look,
as without the option, and a page that asks for none is only watched.

### WebSocket connections

A WebSocket passes no middleware: Node hands its upgrade to the server's `upgrade` event. `socketShield()`, on
the same kernel, judges it there, again once the app knows who is calling, and each operation sent over it. With
`graphql-ws` on `ws`:

```js
const open = new WeakMap();
const sockets = socketShield(kernel, {
	consent,
	path: '/graphql',
	ip: (req) => clientAddress(req),
	close: (req) => open.get(req)?.close(4403, 'Forbidden'),
});
const wss = new WebSocketServer({server, verifyClient: ({req}) => sockets.upgrade(req) === false});
wss.on('connection', (socket, req) => open.set(req, socket));
useServer({
	schema,
	onConnect: async (ctx) => {
		const user = await userOf(ctx);
		return sockets.caller(ctx.extra.request, {authed: user !== null, user: user?.id}) === false;
	},
	onSubscribe: (ctx, id, payload) => (sockets.message(ctx.extra.request, payload)
		? [new GraphQLError('Forbidden')] : undefined),
}, wss);
```

Each call answers `true` where the Shield refuses, and none throws. `path` is the address the same operations
have over HTTP, so the rules that name it hold here too. Until `caller()` a listed address is let in, so an app
that never calls it protects less. The message that carries a token is not one to hand to `message()`. An open
connection is judged again within five seconds when the rules change, and one they refuse is handed to `close`.

### Whether the process holds rules

A Shield without rules lets every request through and says nothing. `kernel.standing()` says what this process
holds, without a pull and without the network:

```js
kernel.standing();
// {state: 'held', rules: 12, blocking: 9, addresses: 214, pulled_at: 1798761600}
```

`state` is `held`; `blocking-only` when codesafe has not been reached for 24 hours, and only the rules that block
still hold; `none` before the first pull; `unreadable` when codesafe refused the key or sent rules this version
does not know. Under the last two every request passes. It suits your own monitoring, not a public page.

### The refusals of one account

```js
app.use(codesafe.koaRefusals({user: (ctx) => ctx.state.user?.id}));
```

Mounted before the routes, it reports each 403 the app answers a signed-in user; `user` is asked once the
answer is done. codesafe counts how many different requests one account was refused within minutes and marks
the account that keeps trying what it may not reach. `expressRefusals()` is the same for Express, and
`reportRefused(request, response, userId)` is the call behind both.

### An event loop that stood still

A Node service answers every request of a process on one loop: one request that computes for half a minute keeps
all the others waiting, and no error says so. The client watches for it. A timer that fires late by more than the
limit is a standstill, and where requests were open through it the client reports a warning: how long the loop
stood still, how many requests were open and 20 of them, each with how long it had been open, its method, its
path without the query and, for a GraphQL call, its operation's name. No address, no user and nothing else of a
body.

The list starts with the requests that were answered as the loop moved again, each line saying so:
`31.0 s POST /graphql SaveCourse, answered as the loop moved again`. Such a request was running when the loop
stood still, or was answered right behind it, so it is the first one to look at. It is no proof of which request
stopped the loop. The requests still open follow, the newest first.

A host that mounts `koaRefusals()` or `expressRefusals()` has the watch by itself. Another mounts `koaRequests()`
or `expressRequests()` before its own middleware:

```js
app.use(codesafe.koaRequests());
```

`init({stallMs})` sets the limit: 2,000 ms by default, 500 at least, `0` or `false` for no watch. Not reported: a
standstill nobody waited for, a second one within a minute, and anything where `logLevel` is under 4.

## TypeScript

The type declarations ship beside the modules, so there is nothing to install and nothing to declare in the
app. They cover the client whole, and of the Shield what a host or an adapter calls: the kernel with its store
and consent, the middlewares, the second look, `Facts`, `Verdict` and the witnesses of an armed request.

```ts
import * as codesafe from '@ovos-media/codesafe-client';
import {Kernel, Store, Consent, koaShield} from '@ovos-media/codesafe-client/shield';
import type {ParameterizedContext} from 'koa';

type AppContext = ParameterizedContext<{user?: {id: number; isStaff: boolean}}>;

app.use(koaShield(kernel, {
	consent,
	ip: (ctx: AppContext) => codesafe.clientAddress(ctx.req),
	authed: (ctx: AppContext) => ctx.state.user !== undefined,
	staff: (ctx: AppContext) => ctx.state.user?.isStaff === true,
}));
```

- No framework's types are needed. The functions a middleware takes get Koa's `ctx` or Express's `req` as
  `any`: annotate them with your own type, as above, and what they answer is checked against it. `authed`
  answers a boolean, since only `true` says signed in, so `(ctx: AppContext) => ctx.state.user` is a compile
  error and not a caller who is never signed in. A function left without a type is not checked.
- The words are checked too: `reportRefusal()` takes the kinds codesafe knows, `init()` the options it reads,
  and the kernel's `report` hands over a kind the client takes.
- `tsconfig.json` needs a `moduleResolution` that reads a package's `exports`: `node16`, `nodenext` or
  `bundler`. A CommonJS host that loads the package with `require()` needs `module` set to `nodenext`
  (TypeScript 5.8 or newer) or `node20` (5.9 or newer):

```ts
const codesafe = require('@ovos-media/codesafe-client') as typeof import('@ovos-media/codesafe-client');
```

## What leaves the process

- Secrets are removed before a report is sent: secret-named fields and query parameters, token-shaped path
  segments and credentials in a body become `[redacted]`.
- Identities (e-mail addresses, usernames) are sent as they are. codesafe masks them on
  arrival and keeps the original encrypted for an audited reveal.
- An error's report names the file and the line it was thrown at and carries the source lines around that line,
  five before and five after, of a JavaScript or TypeScript source file on this machine alone.
  `init({sourceContext: false})` sends no source lines. Where a build's map sits beside a compiled file, the
  position and the lines are the source's; `init({sourceMaps: false})` reads no map.
- The inventory names installed packages and their exact versions from the lock file, never a path or a URL.
  `init({inventory: false})` turns it off.
- The report of an event loop that stood still lists the open requests by method and path without the query, and
  a GraphQL call's operation name. `init({stallMs: 0})` turns the watch off.
- Every report and every minute's traffic counters name this client's version and the server they come from, by
  the machine's host name; each pull of the Shield's rules names that server too. A report names the `server` the
  app gives in its own `context` or call instead.
- Reports are capped per minute, so an error storm or a scan cannot flood the instance.

## Development

The three modules are developed and tested in the codesafe repository, beside the PHP kernel and against one
conformance corpus, and copied here unchanged; this repository packages them. `npm test` checks that every
entry point loads and exports its public names.

The declaration files are written here, by hand. `npm test` holds each to its module without a compiler: what
the module exports, the members of each class, the options a function reads and the words of each list. After
new modules are copied in, it says which declaration no longer fits. `npm run test:types` compiles the hosts
in [`test/types`](test/types) against the declarations; it fetches the compiler for that run, so the package
itself stays without dependencies.

## Talk to us

codesafe is built and run by [ovos](https://ovos.at/) in Vienna. We use it on our own client sites and services every day, which is why it is shaped the way it is.

- **Questions about the package, or a bug in it** — open an [issue](https://github.com/ovos/codesafe-client-node/issues).
- **Want codesafe for your services?** Write to **[office@ovos.at](mailto:office@ovos.at)**. You get your own instance: we run it for you, or for larger organisations we set one up on your own infrastructure. Happy to just answer whether it fits what you have.
- **Try it first** — the [live demo](https://codesafe-demo.ovos.at/) needs no login.

## License

This package is [MIT](LICENSE) — it is a client, and you can read, fork and audit every line of what runs in your service.

The ovos codesafe it talks to is a commercial product — your own instance, run for you by ovos or set up on your infrastructure. It is not covered by this licence.
