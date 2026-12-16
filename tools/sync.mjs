#!/usr/bin/env node
/**
 * Copies the package's three modules from a codesafe checkout, where they are
 * developed and tested (client-node/). Reads the COMMITTED files (HEAD), never
 * the working tree, so work in progress there does not reach this repository.
 *
 *   node tools/sync.mjs [path to codesafe]            copy (default ../codesafe)
 *   node tools/sync.mjs [path to codesafe] --check    compare only; exit 1 on a difference
 */
import {execFileSync} from 'node:child_process';
import {existsSync, readFileSync, writeFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const FILES = ['codesafe-client.mjs', 'shield.mjs', 'shield-wordpress.mjs'];
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const check = args.includes('--check');
const source = resolve(args.find((arg) => arg.startsWith('--') === false) ?? join(root, '..', 'codesafe'));
// a large buffer: the kernel alone is several hundred kilobytes
const git = (...params) => execFileSync('git', ['-C', source, ...params], {maxBuffer: 64 * 1024 * 1024});
if (existsSync(join(source, 'client-node')) === false) {
	console.error(`no client-node/ in ${source}`);
	process.exit(2);
}
const revision = git('rev-parse', '--short', 'HEAD').toString().trim();
let differing = 0;
for (const file of FILES) {
	const committed = git('show', `HEAD:client-node/${file}`);
	const target = join(root, file);
	const same = existsSync(target) && readFileSync(target).equals(committed);
	if (same) {
		console.log(`same     ${file}`);
		continue;
	}
	differing+= 1;
	if (check) {
		console.log(`differs  ${file}`);
		continue;
	}
	writeFileSync(target, committed);
	console.log(`copied   ${file}`);
}
console.log(`codesafe ${revision}: ${differing} of ${FILES.length} ${check ? 'differ' : 'copied'}`);
process.exit(check && differing > 0 ? 1 : 0);
