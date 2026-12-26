/**
 * Type declarations of shield-wordpress.mjs: what WordPress makes of a request, as a platform
 * module of the Shield kernel. Only a Node host in front of WordPress loads it.
 */
import type {Facts, Platform, Rule} from './shield.mjs';

/**
 * WordPress's platform module. Declared are the functions the kernel calls a module by and the
 * option names a host hands Facts; how the module reads a request is its own.
 */
export class Wordpress implements Platform {
	/** the word the pull names this module by */
	static readonly NAME: 'wordpress';
	/** Facts' options key for the REST API's path prefix, where it is not `wp-json` */
	static readonly OPTION_REST_PREFIX: 'rest_prefix';
	/** Facts' options key for the route WordPress's REST server matched, at a dispatch */
	static readonly OPTION_ROUTE: 'route';
	/** Facts' options key for the methods the matched handler runs as, beside OPTION_ROUTE */
	static readonly OPTION_METHODS: 'methods';
	
	name(): string;
	/** the targets a rule may name: `rest`, `xmlrpc` */
	targets(): string[];
	/** what a target reads of a request */
	values(target: string, facts: Facts): unknown[];
	/** whether a decode step is this module's: `shortcode:<tag>.<attribute>`, `block:<name>.<path>` */
	decodes(step: unknown): boolean;
	/** [the values a decode step reads out of a value, whether they were cut] */
	decode(step: unknown, value: string): [unknown[], boolean | object];
	/** [a batch's requests, whether the kernel did not read them all] */
	subRequests(facts: Facts): [Facts[], unknown];
	reaches(rule: Rule, facts: Facts): unknown;
	overflows(facts: Facts): unknown;
	/** whether WordPress reads a body of this content type as JSON */
	jsonType(contentType: unknown): boolean;
	/** the method WordPress runs a REST request as, where it is not the one sent; else null */
	appMethod(facts: Facts): string | null;
}

/** The module to hand the Kernel: `platforms: [wordpress]`. */
export const wordpress: Wordpress;
