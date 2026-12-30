/**
 * What the declarations refuse. Each line under a directive must be a type error: one that
 * compiles makes its directive an error itself, so a declaration that grew too loose is noticed.
 */
import * as codesafe from '@ovos-media/codesafe-client';
import {Consent, Facts, Kernel, Store, koaShield, shieldAgain} from '@ovos-media/codesafe-client/shield';

const kernel = new Kernel({url: 'https://codesafe.example', key: 'key', store: new Store()});
const consent = new Consent({detect: true});
const verdict = kernel.judge(new Facts(), consent);

// @ts-expect-error a kind the client does not take
void codesafe.reportRefusal('login_failed', 'no such kind');
// @ts-expect-error an option init() does not read
codesafe.init({url: 'https://codesafe.example', key: 'key', rollup: true});
// @ts-expect-error an entry it does not know
codesafe.init({entry: 'cron'});
// @ts-expect-error a feature it does not know
codesafe.init({features: {shield: true}});
// @ts-expect-error a deployable has one name
codesafe.init({service: ['api', 'upload']});
// @ts-expect-error the limit is a number of ms, or false for no watch
codesafe.init({stallMs: true});
// @ts-expect-error a login worked or was refused
codesafe.observeLogin('worked');
// @ts-expect-error a request counts under a route, or under null for none
codesafe.observeRequest({status: 200, method: 'GET'});
// @ts-expect-error an address is read off a request
codesafe.clientAddress('203.0.113.9');
// @ts-expect-error a kernel keeps its rules in a store
new Kernel({url: 'https://codesafe.example', key: 'key'});
// @ts-expect-error the switches are read on every request
koaShield(kernel, {authed: () => true});
// @ts-expect-error an option the middleware does not read
koaShield(kernel, {consent, autheed: () => true});
// @ts-expect-error only `true` says signed in: a user is no answer
koaShield(kernel, {consent, authed: (ctx: {user?: {id: number}}) => ctx.user});
// @ts-expect-error a switch a Consent does not have
new Consent({detect: true, block: true});
// @ts-expect-error a call the kernel does not have
kernel.schdule(consent);
// @ts-expect-error a step of the kernel's own is not declared
kernel.marksOf;
// @ts-expect-error a fact the kernel does not take
new Facts({method: 'GET', url: '/'});
// @ts-expect-error what the app tells of the caller is a boolean
shieldAgain({}, {authed: 'yes'});
// @ts-expect-error an answer is 200, 403 or 429
const status: 500 = verdict.status();
// @ts-expect-error an object with a kernel's calls is no kernel
koaShield({pull: async () => 'fresh'}, {consent});
void status;
