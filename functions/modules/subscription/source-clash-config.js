import yaml from 'js-yaml';
import { urlsToClashOutputProxies } from '../../utils/url-to-clash.js';
import { normalizeWireGuardForClash, splitSubscriptionNodeLines } from '../../utils/clash-proxy.js';

const isMap = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const isFinal = (rule) => /^(MATCH|FINAL)\s*,/i.test(rule.trim());

// An earlier source owns each provider definition. Combining credentials or paths
// from two different definitions would change what the client downloads.
const namedMaps = new Set(['proxy-providers', 'rule-providers', 'sub-rules']);

function mergeDefaults(target, source, section = '') {
    for (const [key, value] of Object.entries(source)) {
        if (!Object.hasOwn(target, key)) {
            Object.defineProperty(target, key, {
                value,
                writable: true,
                enumerable: true,
                configurable: true,
            });
        } else if (namedMaps.has(section)) {
            continue;
        } else if (isMap(target[key]) && isMap(value)) {
            mergeDefaults(target[key], value, key);
        } else if (Array.isArray(target[key]) && Array.isArray(value)) {
            const identity = (entry) =>
                isMap(entry) && entry.name ? entry.name : JSON.stringify(entry);
            const seen = new Set(target[key].map(identity));
            for (const entry of value) {
                const id = identity(entry);
                if (!seen.has(id)) target[key].push(entry);
                seen.add(id);
            }
        }
    }
}

function rewriteRule(rule, resolve) {
    const parts = rule.split(',');
    const index = parts.length - (/^no-resolve$/i.test(parts.at(-1).trim()) ? 2 : 1);
    const name = parts[index].trim();
    const mapped = resolve(name);
    if (!mapped) return null;
    if (mapped !== name) parts[index] = mapped;
    return parts.join(',');
}

function ruleKey(rule) {
    if (isFinal(rule)) return 'MATCH';
    return rule
        .replace(/,\s*no-resolve\s*$/i, '')
        .split(',')
        .slice(0, -1)
        .join(',')
        .trim();
}

export function renderSourceClashConfig(nodeList, options) {
    const { sources, merge } = options.sourceClash;
    const urls = splitSubscriptionNodeLines(nodeList);
    const proxies = [];
    const names = new Set(['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE', 'GLOBAL']);
    const configs = merge ? sources : sources.slice(0, 1);
    for (const { config } of configs) {
        for (const group of config['proxy-groups'] || []) names.add(group.name);
    }

    // Keep primary names stable even when its position in the user's node order is last.
    const renamed = new Map();
    for (const { id, excludedDirect } of sources) {
        if (excludedDirect?.length)
            renamed.set(id, new Map(excludedDirect.map((name) => [name, 'DIRECT'])));
    }
    const entries = [];
    const ranks = new Map(sources.map(({ id }, i) => [id, i]));
    // The URI is only an operator transport. A validated YAML node already has
    // its original name, metadata and protocol settings, including explicit false.
    urls.forEach((url, index) => {
        const entry = options.clashNodeConfigs?.[index];
        let proxy;
        if (entry?.proxy) {
            proxy = normalizeWireGuardForClash({ ...entry.proxy }, options);
            if (proxy) options.onClashNode?.('yaml');
        } else {
            [proxy] = urlsToClashOutputProxies([url], {
                addFlagEmoji: false,
                onClashWarning: options.onClashWarning,
                onClashNode: options.onClashNode,
            });
            if (proxy) delete proxy.metadata;
        }
        if (proxy) entries.push({ proxy, entry, index });
    });
    // A generated suffix must never steal another node's original name.
    const reserved = new Set(entries.map(({ proxy }) => proxy.name));
    entries.sort(
        (a, b) =>
            (ranks.get(a.entry?.sourceId) ?? Infinity) - (ranks.get(b.entry?.sourceId) ?? Infinity)
    );
    for (const { proxy, entry } of entries) {
        const base = proxy.name;
        let suffix = 2;
        if (names.has(base)) {
            do {
                proxy.name = `${base} (${suffix++})`;
            } while (names.has(proxy.name) || reserved.has(proxy.name));
        }
        names.add(proxy.name);
        if (entry) {
            if (!renamed.has(entry.sourceId)) renamed.set(entry.sourceId, new Map());
            const mapping = renamed.get(entry.sourceId);
            if (!mapping.has(entry.proxy.name)) mapping.set(entry.proxy.name, proxy.name);
        }
    }
    for (const { proxy } of entries.sort((a, b) => a.index - b.index)) proxies.push(proxy);

    const result = { proxies };
    const seenRules = new Set();
    const rules = [];
    let finalRule;
    const groupNames = new Set();
    for (const { id, config, names: originalNames, excludedDirect } of configs) {
        const known = new Set(originalNames);
        const resolve = (name) => (known.has(name) ? renamed.get(id)?.get(name) : name);
        const { rules: sourceRules, ...rest } = structuredClone(config);
        if (rest['proxy-groups']) {
            rest['proxy-groups'] = rest['proxy-groups'].filter(({ name }) => {
                if (groupNames.has(name)) return false;
                groupNames.add(name);
                return true;
            });
        }
        for (const group of rest['proxy-groups'] || []) {
            if (!Array.isArray(group.proxies)) continue;
            const members = group.proxies.map(resolve).filter(Boolean);
            // Several excluded exits may now resolve to the same DIRECT member.
            group.proxies = excludedDirect?.length
                ? members.filter((name, i) => name !== 'DIRECT' || i === members.indexOf('DIRECT'))
                : members;
            if (
                !group.proxies.length &&
                !group.use?.length &&
                !group['include-all'] &&
                !group['include-all-proxies']
            ) {
                throw new Error('empty-source-group');
            }
        }
        for (const [key, list] of Object.entries(rest['sub-rules'] || {})) {
            rest['sub-rules'][key] = list.map((rule) => rewriteRule(rule, resolve)).filter(Boolean);
        }
        for (const provider of [
            ...Object.values(rest['proxy-providers'] || {}),
            ...Object.values(rest['rule-providers'] || {}),
        ]) {
            if (provider.proxy) provider.proxy = resolve(provider.proxy);
        }
        mergeDefaults(result, rest);
        if (!merge && sourceRules) {
            result.rules = sourceRules.map((rule) => rewriteRule(rule, resolve)).filter(Boolean);
            break;
        }
        for (const rule of sourceRules || []) {
            const mapped = rewriteRule(rule, resolve);
            if (!mapped) continue;
            const key = ruleKey(mapped);
            if (seenRules.has(key)) continue;
            seenRules.add(key);
            if (isFinal(mapped)) finalRule = mapped;
            else rules.push(mapped);
        }
        if (sourceRules) result.rules = rules;
    }
    for (const { proxy, entry } of entries) {
        const mapped = renamed.get(entry?.sourceId)?.get(proxy['dialer-proxy']);
        if (mapped) proxy['dialer-proxy'] = mapped;
    }
    if (finalRule) rules.push(finalRule);
    return yaml.dump(result, { lineWidth: -1, noRefs: true, noCompatMode: true });
}
