/**
 * The package's own check: every entry point resolves by the package's name
 * and exports its public names. What the modules DO is tested where they are
 * developed, in codesafe, against the same conformance corpus as the PHP twin.
 */
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {existsSync, readFileSync} from 'node:fs';
import {test} from 'node:test';

const CLIENT_FUNCTIONS = [
	'init', 'captureException', 'captureMessage', 'report404', 'reportRefusal', 'observeRequest',
	'announceRelease', 'sendInventory', 'contextFromRequest', 'clientAddress', 'maskName', 'proseName', 'flush',
	'reportRefused', 'koaRefusals', 'expressRefusals',
];
const SHIELD_CLASSES = ['Kernel', 'Store', 'Consent', 'Facts', 'Verdict', 'Ruleset'];
const SHIELD_FUNCTIONS = ['koaShield', 'expressShield', 'koaShieldLater', 'expressShieldLater', 'shieldAgain'];
const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

test('the client loads by the package name and exports its functions', async () => {
	const client = await import('@ovos-media/codesafe-client');
	for (const name of CLIENT_FUNCTIONS) {
		assert.equal(typeof client[name], 'function', name);
	}
	assert.match(client.CLIENT, /^node-client\/\S+$/);
});

test('the Shield kernel loads and exports its classes and middlewares', async () => {
	const shield = await import('@ovos-media/codesafe-client/shield');
	for (const name of [...SHIELD_CLASSES, ...SHIELD_FUNCTIONS]) {
		assert.equal(typeof shield[name], 'function', name);
	}
	assert.equal(typeof shield.CONTRACT, 'number');
	assert.equal(typeof shield.DIALECT, 'string');
});

test('the WordPress module loads and is a platform module the kernel takes', async () => {
	const {isPlatform} = await import('@ovos-media/codesafe-client/shield');
	const {Wordpress, wordpress} = await import('@ovos-media/codesafe-client/shield-wordpress');
	assert.equal(typeof Wordpress, 'function');
	assert.equal(isPlatform(wordpress), true);
});

// a CommonJS host loads the package with require(); Node can do that for an ES module from 22.12
test('require() loads every entry point where Node supports it', {skip: process.features.require_module !== true}, () => {
	const require = createRequire(import.meta.url);
	assert.equal(typeof require('@ovos-media/codesafe-client').init, 'function');
	assert.equal(typeof require('@ovos-media/codesafe-client/shield').Kernel, 'function');
	assert.equal(typeof require('@ovos-media/codesafe-client/shield-wordpress').Wordpress, 'function');
});

test('the package ships every file an entry point names, and its declarations beside it', () => {
	for (const [entry, file] of Object.entries(manifest.exports)) {
		if (entry === './package.json') {
			continue;
		}
		assert.ok(manifest.files.includes(file.replace('./', '')), entry);
		// TypeScript reads the types of ./name.mjs off ./name.d.mts, so no entry point names them
		const declarations = file.replace('./', '').replace(/\.mjs$/, '.d.mts');
		assert.ok(manifest.files.includes(declarations), declarations);
		assert.ok(existsSync(new URL(`../${declarations}`, import.meta.url)), declarations);
	}
});
