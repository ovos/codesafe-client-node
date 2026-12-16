# ovos codesafe — Node.js client

The Node.js client for [ovos codesafe](https://ovos.github.io/codesafe/). It connects a Node service to a
codesafe instance, which detects the attacks on the service and the errors in its code, shields against the
attack pattern while the fix ships, and proves the fix held.

- **Reports** errors, 404s, security events (failed logins, permission denials), per-minute traffic counters
  and the installed npm packages (for the CVE sensor).
- **Shield**: pulls the project's rules from codesafe and judges each request in the process, as a Koa or
  Express middleware. It observes by default and blocks only where the host says so.
- **Zero dependencies.** Three ES modules; nothing is installed beside them.
- **Never breaks the host.** Every failure is swallowed, and the Shield fails open: without a ruleset, or on
  anything thrown, the request passes.

The same rules are judged the same way by the PHP kernel in
[ovos/php-library](https://github.com/ovos/php-library) and the
[WordPress plugin](https://github.com/ovos/codesafe-client-wordpress).

## Status

No version is published yet: the package name is reserved in `package.json`, and the first release will be
announced in [CHANGELOG.md](CHANGELOG.md). Until then the API can change without notice.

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
| `observeRequest({status, method, route, authed})` | one finished response, counted into per-minute traffic counters (`init({rollups: true})`) |
| `announceRelease(release, options)` | a deploy |
| `flush(timeoutMs)` | resolves when the reports on the wire have settled, before a `process.exit()` |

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

## What leaves the process

- Secrets are removed before a report is sent: secret-named fields and query parameters, token-shaped path
  segments and credentials in a body become `[redacted]`.
- Identities (e-mail addresses, usernames) are sent as they are. codesafe masks them on
  arrival and keeps the original encrypted for an audited reveal.
- The inventory names installed packages and their exact versions from the lock file, never a path or a URL.
  `init({inventory: false})` turns it off.
- Reports are capped per minute, so an error storm or a scan cannot flood the instance.

## Development

The three modules are developed and tested in the codesafe repository, beside the PHP kernel and against one
conformance corpus, and copied here unchanged; this repository packages them. `npm test` checks that every
entry point loads and exports its public names.

Report a problem in [the issues](https://github.com/ovos/codesafe-client-node/issues). For a security
problem, contact ovos media through [ovos.at](https://www.ovos.at) instead of opening a public issue.

## License

[MIT](LICENSE)
