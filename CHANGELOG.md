# Changelog

Each entry names the wire string the client sends with every report (`CLIENT`, `node-client/<date>.<n>`),
which is how a codesafe instance shows what a service runs.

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
