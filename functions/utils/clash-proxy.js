import { isLocalProxyEndpoint } from './node-utils.js';

const clashProxyTypes = new Set([
    'direct',
    'ss',
    'ssr',
    'socks5',
    'http',
    'vmess',
    'vless',
    'snell',
    'trojan',
    'hysteria',
    'hysteria2',
    'wireguard',
    'tuic',
    'ssh',
    'mieru',
    'anytls',
    'shadowquic',
    'gost-relay',
    'sudoku',
    'masque',
    'trusttunnel',
    'openvpn',
    'tailscale',
    'zerotier',
    'easytier',
]);
const aliases = { shadowsocks: 'ss', shadowsocksr: 'ssr', https: 'http', hy2: 'hysteria2' };

export const xhttpPaddingFields = {
    xPaddingBytes: 'x-padding-bytes',
    xPaddingObfsMode: 'x-padding-obfs-mode',
    xPaddingMethod: 'x-padding-method',
    xPaddingPlacement: 'x-padding-placement',
    xPaddingHeader: 'x-padding-header',
    xPaddingKey: 'x-padding-key',
};

export const xhttpReuseFields = {
    maxConcurrency: 'max-concurrency',
    maxConnections: 'max-connections',
    cMaxReuseTimes: 'c-max-reuse-times',
    hMaxRequestTimes: 'h-max-request-times',
    hMaxReusableSecs: 'h-max-reusable-secs',
    hKeepAlivePeriod: 'h-keep-alive-period',
};

export const hysteriaUriFields = {
    protocol: 'string',
    fingerprint: 'string',
    ports: 'string',
    obfs: 'string',
    'fast-open': 'boolean',
    'recv-window-conn': 'number',
    'recv-window': 'number',
};

export function warnClashConversion(reason, options = {}) {
    // Only pass fixed reason codes. Node names, URLs and credentials are user data.
    if (options.onClashWarning) options.onClashWarning(reason);
    else console.warn('[Clash conversion]', reason);
}

function validEndpoint({ server, port } = {}) {
    return (
        typeof server === 'string' &&
        /^[a-z0-9_.:[\]-]+$/i.test(server) &&
        Number.isInteger(Number(port)) &&
        Number(port) > 0 &&
        Number(port) <= 65535
    );
}

export function readClashProxy(proxy) {
    if (!proxy || typeof proxy !== 'object' || Array.isArray(proxy)) return null;
    const originalType = typeof proxy.type === 'string' ? proxy.type.toLowerCase() : '';
    const type = Object.hasOwn(aliases, originalType) ? aliases[originalType] : originalType;
    if (!clashProxyTypes.has(type)) return null;
    if ((type === 'vmess' || type === 'vless') && typeof (proxy.uuid || proxy.UUID) !== 'string') {
        return null;
    }
    if (
        type === 'wireguard' &&
        (typeof proxy['private-key'] !== 'string' || !proxy['private-key'])
    ) {
        return null;
    }
    if (typeof proxy.name !== 'string' || !proxy.name.trim()) return null;
    if (
        ['udp', 'tfo', 'tls', 'skip-cert-verify', 'remote-dns-resolve'].some(
            (key) => Object.hasOwn(proxy, key) && typeof proxy[key] !== 'boolean'
        )
    )
        return null;

    const peers = type === 'wireguard' ? proxy.peers : null;
    if (peers !== undefined && peers !== null && !Array.isArray(peers)) return null;
    if (peers?.length) {
        if (!peers.every((peer) => peer && validEndpoint(peer) && !isLocalProxyEndpoint(peer))) {
            return null;
        }
    } else if (type !== 'direct' && !validEndpoint(proxy)) {
        return null;
    }

    if (type !== 'direct' && isLocalProxyEndpoint(proxy)) return null;

    // Bound expansion of YAML aliases and reject keys unsafe to copy into JS objects.
    let remaining = 10000;
    function isConfigValue(value, depth = 0) {
        if (--remaining < 0 || depth > 32) return false;
        if (value === null || typeof value === 'string' || typeof value === 'boolean') return true;
        if (typeof value === 'number') return Number.isFinite(value);
        if (Array.isArray(value)) return value.every((entry) => isConfigValue(entry, depth + 1));
        if (
            !value ||
            typeof value !== 'object' ||
            Object.getPrototypeOf(value) !== Object.prototype
        ) {
            return false;
        }
        return Object.entries(value).every(
            ([key, entry]) =>
                !['__proto__', 'prototype', 'constructor'].includes(key) &&
                isConfigValue(entry, depth + 1)
        );
    }
    if (!isConfigValue(proxy)) return null;

    const result = { ...proxy, type };
    if ((type === 'vmess' || type === 'vless') && !result.uuid) {
        result.uuid = result.UUID;
        delete result.UUID;
    }
    if (originalType === 'https') result.tls = true;
    return result;
}

function parseAddress(address) {
    const [host, prefix, extra] = address.split('/');
    if (extra !== undefined || (prefix !== undefined && !/^(?:0|[1-9]\d{0,2})$/.test(prefix))) {
        return null;
    }
    const isV6 = host.includes(':');
    const limit = isV6 ? 128 : 32;
    if (prefix !== undefined && Number(prefix) > limit) return null;
    if (isV6) {
        if (!/^[0-9a-f:.]+$/i.test(host)) return null;
        try {
            return {
                field: 'ipv6',
                key: `${new URL(`http://[${host}]/`).hostname}/${prefix ?? limit}`,
            };
        } catch {
            return null;
        }
    }
    const octets = host.split('.');
    if (
        octets.length !== 4 ||
        !octets.every((octet) => /^(?:0|[1-9]\d{0,2})$/.test(octet) && Number(octet) <= 255)
    )
        return null;
    return { field: 'ip', key: `${host}/${prefix ?? limit}` };
}

function normalizePeerKey(peer) {
    const { 'preshared-key': legacy, presharedKey, ...result } = peer;
    const key = legacy || presharedKey;
    if (key && !Object.hasOwn(result, 'pre-shared-key')) result['pre-shared-key'] = key;
    return result;
}

export function normalizeWireGuardForClash(proxy, options = {}) {
    if (proxy.type !== 'wireguard') return proxy;
    const { ip, ipv6, 'local-address': localAddress, ...fields } = proxy;
    const result = normalizePeerKey(fields);
    const addresses = new Map();
    function reject(reason) {
        warnClashConversion(reason, options);
        return null;
    }
    for (const value of [ip, ipv6, localAddress]) {
        for (const item of Array.isArray(value) ? value : [value]) {
            if (item == null || item === '') continue;
            if (typeof item !== 'string') return reject('wireguard-invalid-address');
            for (const address of item
                .split(',')
                .map((part) => part.trim())
                .filter(Boolean)) {
                const parsed = parseAddress(address);
                if (!parsed) return reject('wireguard-invalid-address');
                const previous = addresses.get(parsed.field);
                if (previous && previous !== parsed.key) {
                    return reject('wireguard-multiple-addresses-of-same-family');
                }
                if (!previous || (!result[parsed.field].includes('/') && address.includes('/'))) {
                    result[parsed.field] = address;
                }
                addresses.set(parsed.field, parsed.key);
            }
        }
    }
    if (addresses.size === 0) return reject('wireguard-missing-address');
    if (result.peers != null) {
        if (
            !Array.isArray(result.peers) ||
            !result.peers.every((peer) => peer && validEndpoint(peer))
        ) {
            return reject('wireguard-invalid-peers');
        }
        result.peers = result.peers.map(normalizePeerKey);
    }
    return result;
}

/** The cache sidecar is indexed by non-comment, nonempty node lines. */
export function splitSubscriptionNodeLines(nodeList) {
    return String(nodeList || '')
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line && !line.startsWith('#'));
}

export function exportShareUriList(nodeList, clashNodeConfigs) {
    if (!Object.values(clashNodeConfigs || {}).some((entry) => entry.clashOnly)) return nodeList;
    let index = 0;
    return String(nodeList || '')
        .split(/\r?\n/)
        .filter((line) => {
            const trimmed = line.trim();
            return !trimmed || trimmed.startsWith('#') || !clashNodeConfigs[index++]?.clashOnly;
        })
        .join('\n');
}

// Direct outbounds are routing targets, not remote servers. Keep them out of
// name/region filters and host:port deduplication, retaining their positions.
export function separateDirectNodes(nodes) {
    const direct = [];
    const regular = nodes.filter((node, index) => {
        if (node.clashProxy?.type !== 'direct') return true;
        direct.push({ node, index });
        return false;
    });
    function restore(filtered) {
        if (!direct.length) return filtered;
        const output = [];
        let cursor = 0;
        for (const { node, index } of direct) {
            while (output.length < index && cursor < filtered.length) output.push(filtered[cursor++]);
            output.push(node);
        }
        return output.concat(filtered.slice(cursor));
    }
    return { regular, restore };
}
