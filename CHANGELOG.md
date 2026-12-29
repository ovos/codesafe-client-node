# Changelog

Each entry names the wire string the client sends with every report (`CLIENT`, `node-client/<date>.<n>`),
which is how a codesafe instance shows what a service runs.

## 1.0.5

2026-12-29. Wire string `node-client/2026.12.28.1`. The client module and `shield.mjs` change;
`shield-wordpress.mjs` is the file of 1.0.4, byte for byte. A host's code changes nowhere. Update the codesafe
instance first, as for every version.

- **A Shield report names the site.** A report of the Shield carried no host, so the client filled in the
  machine's name and a site's `shield_*` rows read as the pod or the server. Every report of the kernel now
  carries `host`: the request's Host header without its port and trailing dot, in lower case, and for a request
  over HTTP/2 that carries none its `:authority`. All five kinds: `shield_observe`, `shield_block`,
  `shield_rate`, `shield_landed`, `shield_hold`. A request that names no host, or one that reads neither as a
  host's name nor as an IPv6 address in its brackets, still names the machine. The visitor writes this value:
  the kernel judges, lists and counts nothing by it.
- **A GraphQL document carries no mark for its own quotes and names.** A service with a GraphQL API reported
  "shield would hold a request" for everyday requests: the quotes of a document's own strings beside field
  names such as `from`, `order` or `update` made the `sql` mark, and an argument named `data` where a field's
  arguments open (`save(data: $data)`) made the `markup` mark, as a `data:` link would. The kernel reads a
  value by GraphQL's grammar before it gives it one of these two marks (`Graphql`): a well-formed document
  whose strings are plain carries no `sql` mark, and a scheme's name standing as the first name of a field's or
  a directive's arguments carries no `markup` mark. What a caller sends in `variables` is a value of its own,
  read as ever, and a payload written into one of the document's strings keeps its mark. An honest document
  costs 0.003 to 0.014 ms to read.
- **A request that only names another site's address is not held.** A request that changes state and carries a
  `host` mark (a website field, a referrer, a webhook's URL) was held, or reported as "shield would hold a
  request" where the project's hold is off. The kernel now holds what it has a reason to hold
  (`Armed`'s `holdable()`): a watching rule the request matched, a mark of any kind but `host`, or a `host`
  mark whose address is inside the site's own network (the machine itself, a private address, a cloud's
  metadata address, a name only an inside network answers), whoever the caller is. A request that only names
  another site's address stays armed for the fetch witness: nothing is reported for it and nothing is asked.
- **A rule for a JSON body's values reads a GraphQL document's strings.** The target `json-values`, which
  codesafe's payload guards for a JSON body read, gives a rule every string and number of the body and, behind
  them, the strings written inside the request's GraphQL documents: the body's own `query`, the `query` of each
  member one level down (a batch), and the request's own `query` parameter. Each string is read as a GraphQL
  server hands it to the application: its escapes decoded, a block string without the indent its lines share.
  So a payload written into the document itself, and not sent in `variables`, no longer passes those guards:
  it is counted where the guard observes and refused where it blocks. **What may be refused wrongly:** a
  document whose own string quotes `../.env`, `${jndi:` or `UNION SELECT NULL,NULL`, from a caller the guards
  judge. Not read: a multipart `operations` field, a body sent as `application/graphql`, the `variables`
  parameter of a GET, a document two levels down. A request's documents are read 32,768 bytes far.
- **A host that tells who is signed in only at its routes says so.** A host built with `later: true` whose
  first look is given no `authed` names `caller-later` behind `caller` in its pull, so codesafe's Shield page
  can say that the site tells who is signed in at a request's second look alone. An instance from before this
  word drops it.
- **The login that succeeds after a wave of failures is still reported.** Every kind an application reports
  itself counted against one budget of 60 a minute (`maxSecurityPerMinute`), so the failed logins of a
  credential-stuffing wave could spend the report of the login that succeeds after them: the one that says an
  account may have been taken. `auth_success` now counts against a cap of its own, 20 a rolling minute and
  process (`maxAuthSuccessPerMinute`, an option of `init()`). A service that reports more than 20 such logins
  a minute in one process sets the option higher: up to this version they shared the 60. One that lowered
  `maxSecurityPerMinute` to bound its reports sends up to 20 of these beside it and sets both.

The declarations follow: `maxAuthSuccessPerMinute` among `init()`'s options, the class `Graphql`,
`Kernel.KIND_CALLER_LATER` and the second parameter of `callerTold()`, `Armed`'s `holdable()`, and `Facts`'
`reportedHost()` with `HOST_NAME` and `HOST_NAME_MAX`.

## 1.0.4

2026-12-26. Wire string `node-client/2026.12.26.3`. The client module alone changes; `shield.mjs` and
`shield-wordpress.mjs` are the files of 1.0.3, byte for byte. One of the five changes is a security fix, the last
one below. **Every error that has a stack comes back once as a new issue** when a service takes this version
(the first point says why).

- **An error names its file and line.** A report of an error carried neither, so codesafe's FILE column stayed
  empty and errors of one class and message were one issue wherever they were thrown. Every error now carries the
  file and the line it was thrown at, also with `sourceContext` off, since naming a place opens no file. codesafe
  groups by the file as well, so each error with a stack gets a new fingerprint once; messages, 404s and refusals
  keep theirs. A failed `fetch()` keeps its endpoint as its file. Update the codesafe instance first: one from
  before this change stores the part of a path behind a folder named `auth`, `token`, `jwt` or `secret` as
  `[redacted]`.
- **Every report names the client.** Only the hello said which client a service runs. Errors, messages, 404s,
  refusals and the Shield's reports carry `client` now.
- **A caller who hangs up amid the body is no error.** `raw-body`, and with it `body-parser`, `koa-bodyparser`,
  `co-body` and `koa-body`, throws an error of type `request.aborted` then, and each route got an issue for it.
  `captureException()` takes such an error at INFO (6) at most, whatever priority it is given: with the default
  `logLevel` of 4 nothing is sent, and with `logLevel: 6` it is stored as an INFO event, of which codesafe makes
  no issue unless the project is set to. Only the thrown error's own `type` counts, never its message, its code
  or its cause, so a host that hands over a copy of the error carries `type` over or passes the priority
  itself. A crash is reported as any crash.
- **The 403 of a caller who left is reported.** `koaRefusals()` and `expressRefusals()` reported a 403 when the
  answer finished, and the answer of a caller who hung up first never finishes, so that refusal was lost. They
  report once, by the status the answer's head was written with: at the app's own `end()`, at `finish`, at a
  close once the head went out, and under Koa by the 403 the chain set or threw once the chain is over and the
  caller is gone. One case stays unreported outside Koa: the caller left first and the app then sends its 403
  as a file or a stream.
- **Security: a message can no longer make the client read a file.** With `sourceContext` on, which is the
  default, the client reads the source lines around an error's top frame and sends them with the report. A stack
  opens with the error's message, which the client cuts off before it looks for a frame. V8 writes a stack at
  its first read. Where the message changed after that (a logger printed the error first), or where the error
  handed over is a copy with a message of its own and the original's stack, the stack still opened with the old
  message, and a line of it shaped like a frame (`at f (/app/.env:1:1)`) was taken for one: the client read
  the file it named and sent up to eleven lines of it to the codesafe instance. That needs an error whose first
  message holds text a caller chose, a line break included; the lines went to the service's own codesafe
  instance and to nobody else. Every version before this one is affected. A frame now names a JavaScript or
  TypeScript source file on this machine (`.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts`, `.tsx`; no
  `\\host\share` or `//host/share` path), or the next line is tried, for the lines read and for the file and
  line sent alike. A service that fits the description updates, and looks through its events' source lines on
  the instance for lines of a file that is no source file. Left as it is: behind such a stale message a forged
  line that names a real source file is believed, so it can misname the place of an error and have that file's
  lines sent, which a report carries by design.

## 1.0.3

2026-12-26. Wire string `node-client/2026.12.26.2`. A fix for a host that judges a request twice (`later: true`). A
host with one look runs as before.

- **The second look judges a caller who has left.** A request whose caller hung up between the two looks, or
  whose answer was done before the app asked, was not judged a second time. The app's chain went on, so the route
  ran, and a rule only the second look decides was passed: one for callers who are not signed in, one for
  everybody but staff, one on a value of the body. The second look now judges whatever became of the answer, and
  a refusal ends the request though nobody reads it: `shieldAgain()` answers `true`, and `koaShieldLater()` and
  `expressShieldLater()` do not run the rest. A host that judges twice enforces only from this version on.
- Such a request is counted and reported once, as any other. After its caller left it waits for its second look,
  5 seconds at most (`LOOK_WAIT_MS`) and 1000 requests of a kernel at a time (`LOOKS_WAITING_MAX`), under
  `koaShield()` until its chain is done. Then the first look's verdict is settled, and a second look that comes
  later still counts and reports what it found beyond it. The report of a refusal nobody read carries no status.
- A request the second look arms after its answer's end reports what its witnesses see as they speak.

## 1.0.2

2026-12-26. Wire string `node-client/2026.12.26.1`, as in 1.0.1: the three modules are the same files, byte for
byte, so nothing changes in a running app.

- **Type declarations.** Each module has its declarations beside it (`codesafe-client.d.mts`, `shield.d.mts`,
  `shield-wordpress.d.mts`), so a TypeScript host no longer writes its own. They cover the client whole, and of
  the Shield what a host or an adapter calls: the kernel with its store and consent, the middlewares, the
  second look, `Facts`, `Verdict` and the witnesses of an armed request. The kernel's own steps are not
  declared.
- No entry point changes: TypeScript reads `name.d.mts` beside `name.mjs`, with a `moduleResolution` of
  `node16`, `nodenext` or `bundler`. A CommonJS host that loads the package with `require()` needs `module`
  set to `nodenext` (TypeScript 5.8 or newer) or `node20` (5.9 or newer).
- A host that compiled against the package without types is checked from now on. What the declarations refuse
  is a compile error where it was silent before: a kind `reportRefusal()` does not take, an option `init()`
  does not read, an `authed` that answers something other than a boolean. A host that declares the package
  itself keeps its own declarations until it removes them.

## 1.0.1

2026-12-26. Wire string `node-client/2026.12.26.1`. The files are those of codesafe's development branch on that
day. No name is removed, and the kernel judges the rules it was served before as it did. Three things start by
themselves in an app that changes nothing: codesafe serves the kernel the rules written in the new words, the
kernel reports a call into the app's own network, and a report that comes after the answer is still sent. The
last two refuse nothing.

- **A second look, for an app that learns its caller inside its routes.** `koaShield()` and `expressShield()`
  take `later: true`: the first look, before the routes, refuses what needs no caller, and `koaShieldLater()`,
  `expressShieldLater()` or `shieldAgain()` judge the request again where the app knows who is signed in and
  has parsed the body. A rate rule counts the request once for both looks. A route that never looks again is
  only watched.
- **The people who run the app.** `staff`, a function of `ctx` or `req`, says whether the signed-in user is one
  of them. A signed-in user it answers `false` for is judged as a caller who is not signed in is: where
  anybody may register, an account proves nothing. Without `staff` every signed-in user is trusted, as before.
- **Administrators' roles.** `roles` names the roles that carry an administrator's rights in the app, 16 at
  most. A request that asks for one, as a value or as a key, is marked; where codesafe's operator switched
  hold and ask on for the project, such a request that changes state is held and judged.
- **A call into the app's own network.** The kernel reads off a host's spelling whether it is a cloud's
  metadata service, the machine itself or the network around it, and reports when the app's own call to such
  an address, one the request itself named, went out. Only in an app that says who is signed in (`authed`).
- **New words in the pull.** The kernel names `inside` and `json-values`, and `staff` where the app gives it,
  so codesafe serves it the rules written in them. One of codesafe's payload guards is such a rule: it looks
  for a cloud's metadata address in a request, in every value of a JSON body too.
- **The refusals of one account.** `reportRefused()`, and the middlewares `koaRefusals({user})` and
  `expressRefusals({user})`, report a 403 the app answered a signed-in user. codesafe counts how many
  different requests one account was refused within minutes, and marks the account that keeps trying what it
  may not reach.
- A report of what a request with attack values did that comes within 30 seconds after the answer is still
  sent, twice a request at most.

## 1.0.0

2026-12-21. Wire string `node-client/2026.12.13.1`. The first version: the files are those of codesafe 1.0.5,
where they are developed and tested.

- The Node.js client (`codesafe-client.mjs`), the Shield kernel (`shield.mjs`) and WordPress's kernel module
  (`shield-wordpress.mjs`) as one package with three entry points.
- The Shield is the kernel of codesafe 1.0.5. Three things start by themselves, only in an app that passes
  `authed` to the middleware: a response header for the decoy, a report when a request with attack values did
  something, and a report when the Shield would hold a request. None of them refuses anything.
- Two things are the app's to add: one line in its `robots.txt` answer, and one call wherever its code runs a
  database statement it wants watched.
- Holding a request and asking codesafe is built in and off. It starts only when codesafe's operator switches
  it on for the project.
- The Shield needs Node 16.9 or newer. The pull of the rules uses `fetch()`, which Node has from 18; the package
  asks for Node 18.
