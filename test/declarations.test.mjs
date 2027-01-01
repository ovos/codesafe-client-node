/**
 * The declaration files are written by hand beside modules that are copied in, so these checks
 * are what keeps the two together. Without a compiler they say: a module exports what its
 * declarations name and nothing else, a class has every member declared for it, and the options
 * and words a declaration lists are the ones the code reads.
 */
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

const FILES = {
	'codesafe-client': '@ovos-media/codesafe-client',
	shield: '@ovos-media/codesafe-client/shield',
	'shield-wordpress': '@ovos-media/codesafe-client/shield-wordpress',
};
const CLOSES = {'{': '}', '(': ')', '[': ']'};

const read = (file) => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');

/** each module, its source and its declarations without their comments */
const loaded = {};
for (const [file, name] of Object.entries(FILES)) {
	loaded[file] = {
		module: await import(name),
		source: read(`${file}.mjs`),
		declared: read(`${file}.d.mts`).replace(/\/\*[\s\S]*?\*\//g, ''),
	};
}
const client = loaded['codesafe-client'];
const shield = loaded.shield;
const wordpress = loaded['shield-wordpress'];

/** the text between the bracket at `from` and the one that closes it */
const inside = (text, from) => {
	const open = text[from];
	let depth = 0;
	for (let at = from; at < text.length; at++) {
		if (text[at] === open) {
			depth++;
		} else if (text[at] === CLOSES[open] && --depth === 0) {
			return text.slice(from + 1, at);
		}
	}
	
	throw new Error(`no end of the bracket at ${from}`);
};

/** a list's parts, cut at the commas outside every bracket */
const parts = (text) => {
	const found = [];
	let depth = 0;
	let part = '';
	for (const char of text) {
		depth+= '{(['.includes(char) ? 1 : ('})]'.includes(char) ? -1 : 0);
		if (char === ',' && depth === 0) {
			found.push(part);
			part = '';
		} else {
			part+= char;
		}
	}
	
	return [...found, part].map((one) => one.trim()).filter((one) => one !== '');
};

/** the names the destructured parameter at `at` takes, of the parameter list that opens first in `source` */
const taken = (source, at) => {
	const parameter = parts(inside(source, source.indexOf('(')))[at];
	
	return parts(inside(parameter, parameter.indexOf('{'))).map((part) => /^\w+/.exec(part)[0]);
};

/** the properties a text reads of a variable: `told.authed`, `info?.status` */
const readOf = (source, variable) => {
	const reads = source.matchAll(new RegExp(`\\b${variable}\\??\\.(\\w+)`, 'g'));
	
	return [...new Set([...reads].map(([, name]) => name))];
};

/** a module's source from the line that starts with `start` on */
const from = (source, start) => {
	const at = source.indexOf(`\n${start}`);
	assert.notEqual(at, -1, start);
	
	return source.slice(at + 1);
};

/** the constructor of a class, from its parameter list on */
const constructorOf = (constructed) => from(constructed.toString(), '\tconstructor(');

/** the body of a declared class, interface or object type */
const bodyOf = (declared, kind, name) => {
	const start = new RegExp(`^export ${kind} ${name}\\b[^{;]*\\{`, 'm').exec(declared);
	assert.ok(start, `${kind} ${name} is declared`);
	
	return inside(declared, start.index + start[0].length - 1);
};

/** the names an interface or an object type declares; `[key: string]` is none */
const keysOf = (declared, name) => {
	const kind = new RegExp(`^export interface ${name}\\b`, 'm').test(declared) ? 'interface' : 'type';
	
	return [...bodyOf(declared, kind, name).matchAll(/^\t(\w+)\??[:(]/gm)].map(([, key]) => key);
};

/** the words of a union of string literals */
const wordsOf = (declared, name) => {
	const found = new RegExp(`^export type ${name} =([^;]+);`, 'm').exec(declared);
	assert.ok(found, `type ${name} is declared`);
	
	return [...found[1].matchAll(/'([^']*)'/g)].map(([, word]) => word);
};

/** the list a module's source assigns to a constant: its string literals */
const listOf = (source, name) => {
	const start = from(source, `const ${name} = [`);
	
	return [...inside(start, start.indexOf('[')).matchAll(/'([^']*)'/g)].map(([, word]) => word);
};

/** what a module's declarations export, by kind; a function declared twice is one with two signatures */
const exportsOf = (declared) => {
	const found = {};
	for (const [, kind, name] of declared.matchAll(/^export (const|function|class|type|interface) (\w+)/gm)) {
		assert.ok(found[name] === undefined || (found[name] === kind && kind === 'function'), `${name} is declared once`);
		found[name] = kind;
	}
	
	return found;
};

const kindOf = (value) => {
	if (typeof value !== 'function') {
		return 'const';
	}
	
	return /^class\b/.test(Function.prototype.toString.call(value)) ? 'class' : 'function';
};

/** whether a value is of the type a constant is declared with; a type this check does not know holds for nothing */
const holds = (type, value, module) => {
	const literal = /^'(.*)'$/.exec(type);
	if (literal !== null) {
		return value === literal[1];
	}
	if (['number', 'string', 'boolean'].includes(type)) {
		return typeof value === type;
	}
	if (type.endsWith('[]')) {
		return Array.isArray(value);
	}
	if (type.startsWith('Record<')) {
		return value !== null && typeof value === 'object' && Array.isArray(value) === false;
	}
	if (type === 'RegExp') {
		return value instanceof RegExp;
	}
	
	return typeof module[type] === 'function' && value instanceof module[type];
};

/** a declared class's members, one per line that starts one: the further lines of a signature are indented deeper */
const membersOf = (declared, name) => {
	const shapes = [
		['private', /^\t#private;$/],
		['constant', /^\tstatic readonly (\w+): (.+);$/],
		['static', /^\tstatic (\w+)\(/],
		['constructor', /^\tconstructor\(/],
		['method', /^\t(\w+)\(/],
		['field', /^\t(\w+)\??: /],
	];
	const members = [];
	for (const line of bodyOf(declared, 'class', name).split('\n')) {
		if (/^\t[^\t)]/.test(line) === false) {
			continue;
		}
		const shape = shapes.find(([, pattern]) => pattern.test(line));
		assert.ok(shape, `${name}: ${line.trim()}`);
		const [, member = '', type = ''] = shape[1].exec(line);
		members.push({shape: shape[0], member, type});
	}
	
	return members;
};

const sorted = (list) => [...list].sort();

for (const [file, {module, declared}] of Object.entries(loaded)) {
	test(`${file}: the module exports what its declarations name, each as declared`, () => {
		const values = Object.entries(exportsOf(declared)).filter(([, kind]) => kind !== 'type' && kind !== 'interface');
		assert.deepEqual(sorted(values.map(([name]) => name)), sorted(Object.keys(module)));
		for (const [name, kind] of values) {
			assert.equal(kindOf(module[name]), kind, name);
		}
	});
	
	test(`${file}: a declared constant is of its declared type`, () => {
		const constants = [...declared.matchAll(/^export const (\w+): (.+);$/gm)];
		assert.equal(constants.length, Object.values(exportsOf(declared)).filter((kind) => kind === 'const').length);
		for (const [, name, type] of constants) {
			assert.ok(holds(type, module[name], module), `${name}: ${type}`);
		}
	});
	
	test(`${file}: a class has every member declared for it`, () => {
		const classes = Object.entries(exportsOf(declared)).filter(([, kind]) => kind === 'class');
		for (const [name] of classes) {
			const source = module[name].toString();
			for (const {shape, member, type} of membersOf(declared, name)) {
				const label = `${name}.${member || shape}`;
				if (shape === 'private') {
					assert.match(source, /^\t(?:static )?(?:async )?#\w/m, label);
				} else if (shape === 'constant') {
					assert.ok(Object.hasOwn(module[name], member), label);
					assert.ok(holds(type, module[name][member], module), `${label}: ${type}`);
				} else if (shape === 'static') {
					assert.equal(typeof module[name][member], 'function', label);
				} else if (shape === 'method') {
					assert.equal(typeof module[name].prototype[member], 'function', label);
				} else if (shape === 'field') {
					// a field is one the class's own code sets: on `this`, or as a class field
					assert.match(source, new RegExp(`\\bthis\\.${member} = |^\\t${member}(?: = |;)`, 'm'), label);
				}
			}
		}
	});
}

test('the client: init() takes the options its defaults name', () => {
	const defaults = from(client.source, 'const DEFAULTS = {');
	const named = [...inside(defaults, defaults.indexOf('{')).matchAll(/^\t(\w+):/gm)].map(([, name]) => name);
	assert.deepEqual(sorted(keysOf(client.declared, 'InitOptions')), sorted(named));
});

test('the client: its unions are its lists', () => {
	assert.deepEqual(wordsOf(client.declared, 'SecurityKind'), client.module.SECURITY_KINDS);
	assert.deepEqual(wordsOf(client.declared, 'Feature'), listOf(client.source, 'HELLO_FEATURES'));
	assert.deepEqual(wordsOf(client.declared, 'Entry'), listOf(client.source, 'ENTRIES'));
	// a report's own tags ride beside the context
	assert.deepEqual(sorted(keysOf(client.declared, 'ReportExtra')), sorted([...listOf(client.source, 'CONTEXT_KEYS'), 'tags']));
});

test('the client: an options type names what its function takes', () => {
	const {module, declared} = client;
	assert.deepEqual(sorted(keysOf(declared, 'ReleaseOptions')), sorted(readOf(module.announceRelease.toString(), 'options')));
	assert.deepEqual(sorted(keysOf(declared, 'RefusedOptions')), sorted(taken(module.reportRefused.toString(), 3)));
	assert.deepEqual(keysOf(declared, 'RefusalsOptions'), taken(module.koaRefusals.toString(), 0));
	assert.deepEqual(keysOf(declared, 'RefusalsOptions'), taken(module.expressRefusals.toString(), 0));
	assert.deepEqual(sorted(keysOf(declared, 'RequestObservation')), sorted(readOf(module.observeRequest.toString(), 'info')));
});

test('the client: what a function answers has the declared keys', () => {
	const {module, declared} = client;
	const request = {
		method: 'post',
		url: '/a?b=1',
		headers: {
			'user-agent': 'test',
			referer: 'https://site.example/',
			traceparent: '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01',
			'content-type': 'application/json',
		},
		socket: {remoteAddress: '203.0.113.9'},
		body: {a: 1},
	};
	const context = module.contextFromRequest(request, {statusCode: 500}, '/a');
	assert.deepEqual(sorted(Object.keys(context)), sorted(keysOf(declared, 'RequestContext')));
	const lock = {lockfileVersion: 3, packages: {'': {name: 'app'}, 'node_modules/left-pad': {version: '1.3.0'}}};
	const inventory = module.inventoryPayload(lock, '24.1.0');
	assert.deepEqual(sorted(Object.keys(inventory)), sorted(keysOf(declared, 'InventoryPayload')));
	assert.deepEqual(sorted(Object.keys(inventory.items[0])), sorted(keysOf(declared, 'InventoryItem')));
	// the hello is built only after init(): its keys are read off the object the function answers
	const hello = from(module.helloPayload.toString(), '\treturn {');
	const said = [...inside(hello, hello.indexOf('{')).matchAll(/^\t\t(\w+):/gm)].map(([, key]) => key);
	assert.deepEqual(keysOf(declared, 'HelloPayload'), said);
});

test('the kernel: an options type names what its constructor takes', () => {
	const {module, declared} = shield;
	assert.deepEqual(sorted(keysOf(declared, 'KernelOptions')), sorted(taken(constructorOf(module.Kernel), 0)));
	assert.deepEqual(sorted(keysOf(declared, 'FactsOptions')), sorted(taken(constructorOf(module.Facts), 0)));
	assert.deepEqual(sorted(keysOf(declared, 'Switches')), sorted(taken(constructorOf(module.Consent), 0)));
	const standing = readOf(constructorOf(module.Facts).split('\n\t}\n')[0], 'standing');
	assert.deepEqual(sorted(keysOf(declared, 'Standing')), sorted(standing));
});

test('the kernel: the middlewares take the declared options', () => {
	const {module, source, declared} = shield;
	const caller = keysOf(declared, 'CallerOptions');
	const whole = sorted([...keysOf(declared, 'ShieldOptions'), ...caller]);
	assert.deepEqual(whole, sorted(taken(module.koaShield.toString(), 1)));
	assert.deepEqual(whole, sorted(taken(module.expressShield.toString(), 1)));
	const sockets = [...whole.filter((name) => name !== 'later' && name !== 'folder'), ...keysOf(declared, 'SocketOptions')];
	assert.deepEqual(sorted(sockets), sorted(taken(module.socketShield.toString(), 1)));
	// what the later middlewares ask, and what a second look is told
	assert.deepEqual(sorted(caller), sorted(taken(from(source, 'const toldBy = '), 1)));
	const told = from(source, 'const toldCaller = ').split('\n};\n')[0];
	assert.deepEqual(sorted(keysOf(declared, 'CallerTold')), sorted(readOf(told, 'told')));
});

test('the kernel: what it says of its rules and of a connection is declared', () => {
	const {module, declared} = shield;
	const kernel = new module.Kernel({url: 'https://codesafe.test', key: 'k', store: new module.Store()});
	assert.deepEqual(sorted(Object.keys(kernel.standing())), sorted(keysOf(declared, 'RulesHeld')));
	const calls = module.socketShield(kernel, {consent: new module.Consent()});
	assert.deepEqual(sorted(Object.keys(calls)), sorted(keysOf(declared, 'SocketShield')));
});

test('the kernel: its unions are its constants', () => {
	const {module, declared} = shield;
	const {Verdict, Kernel, Armed, Hold} = module;
	assert.deepEqual(wordsOf(declared, 'Outcome'), [Verdict.PASS, Verdict.OBSERVE, Verdict.BLOCK]);
	const kinds = [Verdict.KIND_OBSERVE, Verdict.KIND_BLOCK, Verdict.KIND_RATE, Armed.KIND, Hold.KIND];
	assert.deepEqual(wordsOf(declared, 'ShieldKind'), kinds);
	// the kernel hands its reports to the client: its kinds are the client's own `shield_` ones
	assert.deepEqual(wordsOf(declared, 'ShieldKind'), client.module.SECURITY_KINDS.filter((kind) => kind.startsWith('shield_')));
	const pulls = Object.keys(Kernel).filter((name) => name.startsWith('PULL_'));
	assert.deepEqual(wordsOf(declared, 'PullResult'), pulls.map((name) => Kernel[name]));
	assert.deepEqual(wordsOf(declared, 'Witness'), Armed.WITNESSES);
	assert.deepEqual(wordsOf(declared, 'UserWord'), Armed.USER_WORDS);
});

test('a platform module is declared with the functions the kernel takes one by', () => {
	const {PLATFORM_MEMBERS} = shield.module;
	assert.deepEqual(keysOf(shield.declared, 'Platform'), PLATFORM_MEMBERS);
	const methods = membersOf(wordpress.declared, 'Wordpress').filter(({shape}) => shape === 'method');
	assert.deepEqual(methods.map(({member}) => member), PLATFORM_MEMBERS);
});
