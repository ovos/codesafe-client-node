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

1.0.5 is the current version; [CHANGELOG.md](CHANGELOG.md) says what each version holds. A version is released
as a tag of this repository and not on the npm registry: install it with
`npm install github:ovos/codesafe-client-node#v1.0.5`.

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
| `reportRefusal(kind, message, extra)` | a refusal the app made on purpose: `auth_failure`, `csrf_reject`, `permission_denied`, `rate_limited` … |
| `reportRefused(request, response, userId)` | a 403 the app answered a signed-in user, by the request it refused; the middlewares `koaRefusals({user})` and `expressRefusals({user})` call it for every answer |
| `observeRequest({status, method, route, authed})` | one finished response, counted into per-minute traffic counters (`init({rollups: true})`) |
| `announceRelease(release, options)` | a deploy |
| `flush(timeoutMs)` | resolves when the reports on the wire have settled, before a `process.exit()` |

`logLevel` is the least severe priority that is sent, 4 (WARNING) unless `init()` says otherwise. A caller who hangs
up amid a request's body (an error of type `request.aborted`) is taken at INFO, so it is sent only with
`logLevel: 6`, and codesafe makes no issue of an INFO event unless the project is set to.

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

### The refusals of one account

```js
app.use(codesafe.koaRefusals({user: (ctx) => ctx.state.user?.id}));
```

Mounted before the routes, it reports each 403 the app answers a signed-in user; `user` is asked once the
answer is done. codesafe counts how many different requests one account was refused within minutes and marks
the account that keeps trying what it may not reach. `expressRefusals()` is the same for Express, and
`reportRefused(request, response, userId)` is the call behind both.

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
  `init({sourceContext: false})` sends no source lines.
- The inventory names installed packages and their exact versions from the lock file, never a path or a URL.
  `init({inventory: false})` turns it off.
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
