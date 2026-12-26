/**
 * A CommonJS host in TypeScript: Node loads the package with require() from 22.12 on, and its
 * types come with it. Compiled and never run.
 */
import codesafe = require('@ovos-media/codesafe-client');
import shield = require('@ovos-media/codesafe-client/shield');
import platform = require('@ovos-media/codesafe-client/shield-wordpress');

/** the modules' types, for a host that loads them only where it needs them */
type Client = typeof import('@ovos-media/codesafe-client');
type Shield = typeof import('@ovos-media/codesafe-client/shield');
type Kernel = InstanceType<Shield['Kernel']>;
type Observation = import('@ovos-media/codesafe-client').RequestObservation;

declare function require(name: string): unknown;
declare const env: Record<string, string | undefined>;

codesafe.init({url: env.CODESAFE_URL, key: env.CODESAFE_KEY});
const kernel: Kernel = new shield.Kernel({
	url: env.CODESAFE_URL,
	key: env.CODESAFE_KEY,
	store: new shield.Store(),
	report: (kind, message, extra) => codesafe.reportRefusal(kind, message, extra),
	platforms: [platform.wordpress],
});
const consent = new shield.Consent({detect: true});
kernel.schedule(consent);

const late = require('@ovos-media/codesafe-client') as Client;
const lateShield = require('@ovos-media/codesafe-client/shield') as Shield;
const middleware = lateShield.koaShield(kernel, {consent, ip: (ctx: {req: object}) => late.clientAddress(ctx.req)});
const observation: Observation = {status: 200, method: 'GET', route: '/'};
late.observeRequest(observation);
const again: boolean | Promise<boolean> = lateShield.shieldAgain({}, {authed: false});
void [middleware, again];
