# Changelog

Each entry names the wire string the client sends with every report (`CLIENT`, `node-client/<date>.<n>`),
which is how a codesafe instance shows what a service runs.

## 1.0.10

2027-01-01. Wire string `node-client/2027.01.01.1`. `shield.mjs` changes; the client module changes in that string
alone, and `shield-wordpress.mjs` is the file of 1.0.4, byte for byte. A host's code changes nowhere unless it takes
one of the new calls. Update the codesafe instance first, as for every version.

- **The Shield judges WebSocket connections.** `socketShield(kernel, options)` stands beside `koaShield()` or
  `expressShield()` and has three calls: `upgrade()` for the connection as it comes, `caller()` once the app knows
  who is calling, `message()` for each operation sent over it. Until now a listed address could open a connection,
  and a virtual patch for a GraphQL operation held over HTTP alone. An open connection is judged again within five
  seconds when the rules change, so a block reaches one that has been open for hours.
- **A service can ask whether it holds rules, and since when.** `kernel.standing()` answers the state, the number of
  rules, how many of them block, the listed addresses and the second codesafe last confirmed them, without a pull.
- Each pull names the server it comes from (`X-Shield-Server`, the host name as the reports spell it).

## 1.0.9

2026-12-31. Wire string `node-client/2026.12.31.1`. `shield.mjs` changes; the client module changes in that string
alone, and `shield-wordpress.mjs` is the file of 1.0.4, byte for byte. A host's code changes nowhere. Update the
codesafe instance first, as for every version: an instance from before this one goes on sending 25 rules.

- **A service keeps 100 match and rate rules, where it kept 25.** With each pull the kernel says how many it keeps
  (`rules-100` in `X-Shield-Kinds`), and codesafe sends it that many, the newest first. It keeps no more than that
  whatever it is sent. An older version is sent 25 as before, so services can be updated one by one, in any order;
  until all of a project's services are, codesafe says which rules only some of them have.
- A rule costs a request about a microsecond, so 100 rules stay near a tenth of a millisecond. Virtual patches and
  rules on one address have places of their own, as before.

## 1.0.8

2026-12-31. Wire string `node-client/2026.12.30.3`. The client module changes; `shield.mjs` is the file of 1.0.7
and `shield-wordpress.mjs` the file of 1.0.4, byte for byte. A host's code changes nowhere. Update the codesafe
instance first, as for every version; an instance from before this one ignores what is new here.

- **An error on every server at once can be told as one.** Every report names the server it comes from: `server`
  in its extra data, the machine's host name as its traffic counters give it (anything outside `[A-Za-z0-9._-]`
  is a dash, 64 characters). codesafe says a new error that every server of one kind reports within two minutes
  in one message, and can tell so only of reports that name their server. In a container the host name is the
  container's. A `server` the app gives in `init({context})` or with the call stays.
- **The traffic counters say which client sent them** (`client`, the wire string), so codesafe knows what a
  server runs before its first error, and does not wait for a server of another kind. It needs
  `init({rollups: true})`, as the counters do.
- The declarations say what `server` in a report's extra data is, and the README says under "What leaves the process"
  that the host name does.

## 1.0.7

2026-12-30. Wire string `node-client/2026.12.30.2`. The client module and `shield.mjs` change;
`shield-wordpress.mjs` is the file of 1.0.4, byte for byte. A host's code changes nowhere unless it takes one of
the new calls. Update the codesafe instance first, as for every version: an instance from before this one drops
a report of a kind it does not know.

- **A block set by hand in codesafe is counted by itself.** codesafe hands the kernel a number for each address
  of a project's own block list, and the kernel counts a request it refuses from such an address under that
  number as well, so codesafe says of each block how often it refused. Nothing of a refused request is stored
  for it and no address leaves the service: the traffic counters carry the number. 200 numbers are kept at most.
- **Rules on one address no longer take the places of the other rules.** The kernel keeps 200 match rules that
  name one address beside its 25 match and rate rules. Before, such rules filled the 25 and the oldest fell
  behind the cap: a project that blocks many single addresses with rules gets all of them back with this
  version.
- **codesafe is told whether the host gave `credential`.** A host that learns its caller at a route (`later`)
  says at each pull whether it was given the `credential` option. codesafe's sentences about a blocked address
  then say what happens on this service: refused at its first request on every path, or at the second look
  alone. Nothing to do in the host.
- **Logins that worked are counted beside the ones that were refused.** `observeLogin(true)` for a login that
  worked, `observeLogin(false)` for one the app refused: two numbers a minute in the traffic counters
  (`init({rollups: true})`), no account and no address. An alert on refused logins then says how the same
  minutes went ("12 worked, 4 refused"), which the reports cannot say, since a login that works at its first
  try is reported nowhere. Call it once per attempt, where the app decides.
- **Two kinds for an account's own life.** `reportRefusal('account_created', …)` for a sign-up a person
  completed and `reportRefusal('password_reset', …)` for a reset that went through, each with the account as
  `userId`. One alone is nothing: codesafe alerts on many at once and on a sign-up from an address it knows as
  an offender. Not for accounts an import or an administrator creates. They count against a budget of their
  own (`init({maxAccountsPerMinute})`, 60), so a wave of refusals crowds no sign-up out and a wave of sign-ups
  no refusal.
- The README says what an app does whose sign-in form is on its home page.

## 1.0.6

2026-12-29. Wire string `node-client/2026.12.29.3`. The client module and `shield.mjs` change;
`shield-wordpress.mjs` is the file of 1.0.4, byte for byte. A host's code changes nowhere unless it takes one of
the new options. Update the codesafe instance first, as for every version: an instance from before this one
reads the new fields as nothing and would open each report of a mapped frame as a new issue.

- **A service that runs compiled code is reported at its source.** The client reads the map a build wrote
  beside a compiled file (`build/x.js.map` beside `build/x.js`) and reports a frame at its source: the event's
  file and line are the source's, the lines under the frame are the source's, and the stack's first 20 frames
  read `at run (/app/src/x.ts:27:9) [was x.js:39:15]`. The file the frame ran as travels as `compiledFile`,
  and codesafe groups by it, so a service that takes this version keeps its issues. Not read: a map named by a
  `sourceMappingURL` comment, an inline map, an index map, a map of more than 4 MiB and a map anywhere but
  beside the file; nothing is fetched. `init({sourceMaps: false})` switches it off; unset, it follows
  `sourceContext`. A service started with `--enable-source-maps` sends no `compiledFile` and nothing changes
  for it. A rule's file condition is matched against the source's file from now on, so a rule that names a
  compiled file's ending stops matching a mapped report.
- **An event loop that stood still is reported.** One request that computes for half a minute keeps every
  other request of the process waiting, and no error says so. The client watches for it: a timer that fires
  late by more than the limit is a standstill, and where requests were open then it reports a message at
  WARNING, "the event loop stood still for 31.0 s (open requests: 7, taken up right after: 3)", with 20 of
  the requests that were open through it: how long each had been open, its method, its path without the query
  and, for a GraphQL call, its operation's name. No address, no user and nothing else of a body. The list
  starts with the requests answered as the loop moved again, each line saying so: a request that computes for
  seconds and answers in the same turn is such a one, so it is the first to look at. It is no proof of which
  request stopped the loop. Not reported: a standstill nobody waited for, a second one within a minute, and
  anything where `logLevel` is under 4. A host that mounts `koaRefusals()` or `expressRefusals()` has it by
  itself; another mounts the new `koaRequests()` or `expressRequests()` before its own middleware.
  `init({stallMs})` sets the limit: 2,000 ms by default, 500 at least, `0` or `false` for no watch.
- **Several deployables of one project keep each its package list.** An application of several deployables, an
  API beside an upload service, each with a lock file of its own, reported all lists under the project's one
  key, and each report replaced the other's: the packages of whichever service reported first were never
  checked for a vulnerable version. `init({service: 'upload'})` names the deployable, and codesafe keeps its
  list beside the others'. The name is made to fit (`serviceName()`: lower case, anything outside letters,
  digits, `-` and `_` a dash, 32 at most). A service that names none reports as before.
- **The first look can be told that a request carries nothing to sign in by.** An app that learns who is
  signed in only inside its routes has the Shield look twice (`later: true`). Its first look could not tell the
  caller, so a listed address and a rule for visitors refused only where a route asked for the second look: a
  route that answers 401, and a path no route takes, were counted and served. `koaShield()` and
  `expressShield()` take `credential`, a function of the request that answers whether it carries anything a
  caller could be signed in by; a request it answers `false` for is judged at the first look as a visitor's.
  Only `false` says so, and it is read only with `later: true` and without `authed`.
- **A request held at the first look is asked about again where its body adds a reason.** For a host that
  looks twice: a request held at a first look that knows the caller is asked about once more at the second
  look where its body arms it with a mark or a watching rule the first had not read, two questions at most.
  With the project's hold off such a request is reported twice as one that would be held.
- **A function that answers with a promise is read as no answer.** A function a middleware is given (`authed`,
  `user`, `session`, `staff`, `credential`, `can`, `nonce`) answers at once or not at all. One that returned a
  rejecting promise ended the process, and a `user` given as a promise named every caller `[object Promise]`.
  A promise is now read as no answer and its rejection is taken.
- **A sign-in path may name a folder.** A project's own sign-in paths were whole paths, so an application that
  names the sign-in provider or the tenant in the path could not list them, and a person behind a listed
  address did not reach the provider's callback. A line that ends in `/*` behind a folder's name, set on the
  codesafe instance, is a sign-in folder: every path below it passes a listed address, however deep, never the
  folder itself. A path passes only as sent without a run of slashes or a dot segment. A kernel from before
  compares such a line as a whole path, so nothing below the folder passes there until it is updated.
- **The README says where the Shield's store belongs in containers:** on a volume that outlives the
  container. A store in the container's own file system is gone with it, and a container that starts while
  codesafe cannot be reached then runs without any rules until its first pull succeeds.
- **Declarations:** `sourceMaps`, `stallMs` and `service` on `init()`'s options, `credential` on the Shield
  middlewares' options, and the new `koaRequests()`, `expressRequests()`, `requestOpened()`, `stallCheck()`
  and `serviceName()`.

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
