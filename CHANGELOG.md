# Changelog

Versions follow [semantic versioning](https://semver.org/). Each entry names the wire string the client
sends with every report (`CLIENT`, `node-client/<date>.<n>`), which is how a codesafe instance shows what a
service runs.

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
