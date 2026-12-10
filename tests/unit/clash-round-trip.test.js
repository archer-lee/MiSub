/* @vitest-environment node */
import { spawn, spawnSync } from 'node:child_process';
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Miniflare } from 'miniflare';
import { afterEach, describe, expect, it, vi } from 'vitest';
import yaml from 'js-yaml';

import { convertClashProxyToUrl } from '../../functions/utils/clash-to-url.js';
import { normalizeWireGuardForClash } from '../../functions/utils/clash-proxy.js';
import { generateClashConfig, urlToClashProxy } from '../../functions/utils/url-to-clash.js';
import {
    generateBuiltinClashConfig,
    generateProxiesOnly,
} from '../../functions/modules/subscription/builtin-clash-generator.js';
import { renderClashFromIniTemplate } from '../../functions/modules/subscription/template-pipeline.js';
import { renderClashYamlProfileTemplate } from '../../functions/services/processor-service.js';
import { renderClashProxyGroup } from '../../functions/modules/subscription/clash-proxy-groups.js';
import {
    CLASH_SOURCE_CACHE_VARIANT,
    generateCacheKey,
} from '../../functions/services/node-cache-service.js';
import {
    buildSubscriptionNodeCacheKey,
    generateCombinedNodeList,
} from '../../functions/services/subscription-service.js';
import { ProcessorService } from '../../functions/services/processor-service.js';
import { handleMisubRequest } from '../../functions/modules/subscription/main-handler.js';
import { SettingsCache, StorageFactory } from '../../functions/storage-adapter.js';

const ipv4 = '172.16.0.2/29';
const ipv6 = '2606:4700:110:81cf:afd6:7564:e1f3:2827/120';
const endpoint = { server: '198.51.100.5', port: 443 };
const uuid = '11111111-2222-4333-8444-555555555555';

function wireguardPublicKey(byte) {
    const der = Buffer.concat([
        Buffer.from('302e020100300506032b656e04220420', 'hex'),
        Buffer.alloc(32, byte),
    ]);
    const key = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
    return createPublicKey(key)
        .export({ type: 'spki', format: 'der' })
        .subarray(-32)
        .toString('base64');
}

const preSharedKey = Buffer.alloc(32, 4).toString('base64');
const wireguard = {
    name: 'Fixture WireGuard',
    type: 'wireguard',
    ip: ipv4,
    ipv6,
    'private-key': Buffer.alloc(32, 1).toString('base64'),
    peers: [
        {
            ...endpoint,
            'public-key': wireguardPublicKey(2),
            'preshared-key': preSharedKey,
            'allowed-ips': ['0.0.0.0/0'],
        },
        {
            ...endpoint,
            port: 8443,
            'public-key': wireguardPublicKey(3),
            'allowed-ips': ['::/0'],
            reserved: [1, 2, 3],
        },
    ],
    mtu: 1280,
    'persistent-keepalive': 20,
    dns: ['1.1.1.1', '2606:4700:4700::1111'],
};

const vmess = {
    ...endpoint,
    name: 'Fixture VMess',
    type: 'vmess',
    uuid,
    alterId: 0,
    cipher: 'auto',
    tls: true,
    network: 'http',
    alpn: ['h2'],
    'packet-encoding': 'xudp',
    'http-opts': {
        method: 'POST',
        path: ['/x', '/y'],
        headers: { Host: ['example.com', 'alternate.example'], 'X-Fixture': ['one', 'two'] },
    },
};
const vless = {
    ...endpoint,
    name: 'Fixture XHTTP',
    type: 'vless',
    uuid,
    tls: true,
    network: 'xhttp',
    fingerprint: 'aa'.repeat(32),
    'client-fingerprint': 'chrome',
    alpn: ['h2', 'http/1.1'],
    encryption: `mlkem768x25519plus.native.0rtt.${Buffer.from(wireguardPublicKey(5), 'base64').toString('base64url')}`,
    'skip-cert-verify': false,
    tfo: false,
    xudp: true,
    'packet-encoding': 'xudp',
    'xhttp-opts': {
        host: 'example.com',
        path: '/',
        mode: 'auto',
        headers: { 'User-Agent': 'MiSub fixture' },
        'reuse-settings': {
            'max-concurrency': '2-4',
            'c-max-reuse-times': '0',
            'h-max-request-times': '300-600',
            'h-max-reusable-secs': '180-300',
            'h-keep-alive-period': 5,
            'max-connections': '0',
        },
        'x-padding-bytes': '32-256',
    },
};
const vlessHttp = {
    ...endpoint,
    name: 'Fixture VLESS HTTP',
    type: 'vless',
    uuid,
    network: 'http',
    'http-opts': vmess['http-opts'],
};
const ss = {
    ...endpoint,
    name: 'Fixture SS',
    type: 'ss',
    cipher: 'aes-128-gcm',
    password: 'fixture-only',
    udp: false,
};
const hysteria = {
    ...endpoint,
    name: 'Fixture Hysteria',
    type: 'hysteria',
    protocol: 'udp',
    up: '10 Mbps',
    down: '20 Mbps',
    'auth-str': 'fixture-only',
    alpn: ['h3'],
    'recv-window-conn': 65536,
};
const socks5 = { ...endpoint, name: 'Fixture SOCKS', type: 'socks5', udp: true };
const fixtureNodes = [wireguard, vmess, vless, vlessHttp, ss, hysteria, socks5];
const sourceYaml = yaml.dump({ proxies: fixtureNodes }, { noRefs: true });
const generationSettings = {
    preserveClash: true,
    enableSubscriptions: false,
    operators: [
        {
            type: 'rename',
            params: {
                regex: {
                    enabled: true,
                    rules: [{ pattern: '^Fixture ', replacement: 'Renamed ' }],
                },
            },
        },
    ],
};
const wgUri = `wireguard://key@198.51.100.5:443?address=${encodeURIComponent(`${ipv4},${ipv6}`)}&pre-shared-key=psk#WG`;

afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    SettingsCache.clear();
});

describe('Clash WireGuard output adaptation', () => {
    it.each([
        [{ ip: ipv4 }, { ip: ipv4 }],
        [{ ipv6 }, { ipv6 }],
        [{ ip: [ipv4] }, { ip: ipv4 }],
        [
            { ip: `${ipv4}, ${ipv6}`, ipv6 },
            { ip: ipv4, ipv6 },
        ],
        [
            { ip: [ipv4, ipv6], ipv6: ipv6.toUpperCase() },
            { ip: ipv4, ipv6 },
        ],
        [{ ip: ['172.16.0.2', '172.16.0.2/32'] }, { ip: '172.16.0.2/32' }],
    ])('converts addresses %j with no changes to the shared proxy', (input, expected) => {
        const proxy = Object.freeze({ type: 'wireguard', ...input });
        const result = normalizeWireGuardForClash(proxy);
        expect(result).toEqual({ type: 'wireguard', ...expected });
        expect(proxy).toEqual({ type: 'wireguard', ...input });
    });

    it.each([
        [{ ip: ['172.16.0.2/32', '172.16.0.3/32'] }, 'wireguard-multiple-addresses-of-same-family'],
        [{ ipv6: ['2001:db8::1', '2001:db8::2'] }, 'wireguard-multiple-addresses-of-same-family'],
        [{ ip: '256.1.1.1/32' }, 'wireguard-invalid-address'],
        [{ ip: '172.16.0.2/33' }, 'wireguard-invalid-address'],
        [{ ipv6: '2001::db8::1/128' }, 'wireguard-invalid-address'],
        [{ ipv6: '2001:db8::1/129' }, 'wireguard-invalid-address'],
        [{ ip: [] }, 'wireguard-missing-address'],
    ])('emits a safe diagnostic for %j', (input, reason) => {
        const onClashWarning = vi.fn();
        expect(
            normalizeWireGuardForClash({ type: 'wireguard', ...input }, { onClashWarning })
        ).toBeNull();
        expect(onClashWarning).toHaveBeenCalledExactlyOnceWith(reason);
    });

    it('adapts old URI caches on every Clash output path and keeps the shared address array', () => {
        const opts = { addFlagEmoji: false, ruleLevel: 'none' };
        const outputs = [
            generateClashConfig([wgUri], opts),
            generateProxiesOnly(wgUri, opts),
            generateBuiltinClashConfig(wgUri, opts),
            renderClashFromIniTemplate('[Proxy Group]\nSelect = select, .*\n[Rule]\nMATCH,Select', {
                ...opts,
                nodeList: wgUri,
            }),
            renderClashYamlProfileTemplate('proxy-groups: []\nrules: []', wgUri, opts),
        ];
        for (const output of outputs) {
            expect(yaml.load(output).proxies[0]).toMatchObject({
                ip: ipv4,
                ipv6,
                'pre-shared-key': 'psk',
            });
            expect(yaml.load(output).proxies[0]).not.toHaveProperty('preshared-key');
        }
        expect(urlToClashProxy(wgUri).ip).toEqual([ipv4, ipv6]);
    });
});

it('preserves represented VMess, VLESS and SS fields through share URIs', () => {
    const vmessRoundTrip = urlToClashProxy(convertClashProxyToUrl(vmess));
    expect(vmessRoundTrip).toMatchObject({
        cipher: vmess.cipher,
        alpn: vmess.alpn,
        'packet-encoding': vmess['packet-encoding'],
        'http-opts': {
            headers: { Host: ['example.com', 'alternate.example'] },
            path: ['/x', '/y'],
        },
    });
    const encryption = 'test-only-encryption-parameter';
    const vlessRoundTrip = urlToClashProxy(convertClashProxyToUrl({ ...vless, encryption }));
    expect(vlessRoundTrip).toMatchObject({
        alpn: vless.alpn,
        encryption,
        fingerprint: vless.fingerprint,
        'packet-encoding': 'xudp',
        'skip-cert-verify': false,
        'xhttp-opts': vless['xhttp-opts'],
    });
    expect(urlToClashProxy(convertClashProxyToUrl(vlessHttp))['http-opts']).toMatchObject({
        path: ['/x'],
        headers: { Host: ['example.com', 'alternate.example'] },
    });
    expect(urlToClashProxy(convertClashProxyToUrl(ss)).udp).toBe(false);
});

it('reports omitted nodes without putting the name, UUID or private key in diagnostics', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const unsupported = { ...vmess, type: 'unrecognized-protocol', name: 'private-node-name' };
    const content = yaml.dump({ proxies: [unsupported, ss] }, { noRefs: true });
    expect(yaml.load(await generateFixtureFrom(content)).proxies).toEqual([ss]);
    expect(warn).toHaveBeenCalledWith('[Clash conversion]', 'unsupported-or-invalid-source-proxy');
    expect(JSON.stringify(warn.mock.calls)).not.toContain(unsupported.name);
    expect(JSON.stringify(warn.mock.calls)).not.toContain(unsupported.uuid);

    const result = await ProcessorService.renderOutput({
        targetFormat: 'clash',
        subName: 'Fixture',
        config: {},
        combinedNodeList:
            'wireguard://private-key@198.51.100.5:443?address=invalid#private-node-name',
    });
    expect(result.headers['X-MiSub-Conversion-Warnings']).toBe('wireguard-invalid-address=1');
    expect(yaml.load(result.content).proxies).toEqual([]);
});

it('keeps distinct source nodes even when their share URIs are identical', async () => {
    const first = {
        ...vless,
        'xhttp-opts': { ...vless['xhttp-opts'], 'download-settings': { path: '/one' } },
    };
    const second = {
        ...first,
        'xhttp-opts': { ...first['xhttp-opts'], 'download-settings': { path: '/two' } },
    };
    expect(convertClashProxyToUrl(first)).toBe(convertClashProxyToUrl(second));
    const generated = await generateFixtureFrom(
        yaml.dump({ proxies: [first, second] }, { noRefs: true })
    );
    const proxies = yaml.load(generated).proxies;
    expect(proxies).toHaveLength(2);
    expect(proxies.map((proxy) => proxy['xhttp-opts']['download-settings'].path)).toEqual([
        '/one',
        '/two',
    ]);
    expect(new Set(proxies.map((proxy) => proxy.name)).size).toBe(2);
});

async function generateFixture(options = {}) {
    vi.stubGlobal(
        'fetch',
        vi.fn(async () => new Response(sourceYaml))
    );
    const context = {};
    const nodes = await generateCombinedNodeList(
        context,
        { enableFlagEmoji: false },
        'Mihomo',
        [{ url: 'https://upstream.example/sub', enabled: true }],
        '',
        generationSettings
    );
    const generated = generateBuiltinClashConfig(nodes, {
        clashNodeConfigs: context.clashNodeConfigs,
        addFlagEmoji: false,
        ruleLevel: 'none',
        isMeta: true,
        ...options,
    });
    return { generated, nodes, clashNodeConfigs: context.clashNodeConfigs };
}

function checkFixture(content, renamed = true) {
    const proxies = yaml.load(content).proxies;
    const { peers, ...wireguardFields } = wireguard;
    const { 'preshared-key': legacy, ...firstPeer } = peers[0];
    const expected = [
        { ...wireguardFields, peers: [{ ...firstPeer, 'pre-shared-key': legacy }, peers[1]] },
        vmess,
        vless,
        vlessHttp,
        ss,
        hysteria,
        socks5,
    ];
    expect(proxies).toEqual(
        expected.map((proxy) => ({
            ...proxy,
            name: renamed ? proxy.name.replace('Fixture ', 'Renamed ') : proxy.name,
        }))
    );
}

it('round-trips Clash YAML through fetch, source parsing, operator chain and generation', async () => {
    const { generated, nodes, clashNodeConfigs } = await generateFixture();
    checkFixture(generated);
    checkFixture(
        renderClashYamlProfileTemplate('proxy-groups: []\nrules: []', nodes, {
            addFlagEmoji: false,
            clashNodeConfigs,
        })
    );
    checkFixture(
        renderClashFromIniTemplate('[Proxy Group]\nSelect = select, .*\n[Rule]\nMATCH,Select', {
            nodeList: nodes,
            addFlagEmoji: false,
            clashNodeConfigs,
        })
    );
    const roundTrip = await generateFixtureFrom(generated);
    checkFixture(roundTrip);
});

async function generateFixtureFrom(content) {
    vi.stubGlobal(
        'fetch',
        vi.fn(async () => new Response(content))
    );
    const context = {};
    const nodes = await generateCombinedNodeList(
        context,
        { enableFlagEmoji: false },
        'Mihomo',
        [{ url: 'https://upstream.example/sub', enabled: true }],
        '',
        { preserveClash: true, enableSubscriptions: false }
    );
    return generateProxiesOnly(nodes, {
        addFlagEmoji: false,
        clashNodeConfigs: context.clashNodeConfigs,
    });
}

it.skipIf(!process.env.MIHOMO_BINARY)(
    'passes a real Mihomo config check of the generated proxies',
    async () => {
        const geodataDir = process.env.MIHOMO_GEODATA_DIR;
        const { generated } = await generateFixture(
            geodataDir
                ? {}
                : {
                      hiddifyCompatible: true,
                      customDnsOverride: 'enable: false',
                  }
        );
        const dir = mkdtempSync(join(tmpdir(), 'misub-mihomo-config-'));
        try {
            if (geodataDir) {
                for (const file of ['geoip.metadb', 'geosite.dat']) {
                    copyFileSync(join(geodataDir, file), join(dir, file));
                }
            }
            const path = join(dir, 'generated.yaml');
            writeFileSync(path, generated);
            const result = spawnSync(process.env.MIHOMO_BINARY, ['-d', dir, '-t', '-f', path], {
                encoding: 'utf8',
                timeout: 10000,
            });
            expect(result.status, result.stdout + result.stderr).toBe(0);
            expect(result.stdout).toContain('test is successful');
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    },
    15000
);

it.each(['kv', 'd1'])(
    'uses the same Clash nodes for fresh, aggregate and source cache responses in %s',
    async (storageType) => {
        const worker = new Miniflare({
            script: 'export default {fetch: () => new Response("ok")}',
            modules: true,
            kvNamespaces: ['MISUB_KV'],
            d1Databases: ['MISUB_DB'],
        });
        try {
            const env = { MISUB_KV: await worker.getKVNamespace('MISUB_KV') };
            if (storageType === 'd1') {
                env.MISUB_DB = await worker.getD1Database('MISUB_DB');
                const schema = readFileSync(new URL('../../schema.sql', import.meta.url), 'utf8');
                await env.MISUB_DB.batch(
                    schema
                        .split(';')
                        .map((statement) => statement.trim())
                        .filter(Boolean)
                        .map((statement) => env.MISUB_DB.prepare(statement))
                );
            }
            const storage = StorageFactory.createAdapter(env, storageType);
            await storage.put('worker_settings_v1', {
                storageType,
                mytoken: 'test-token',
                builtinEnableUdp: true,
                enableFlagEmoji: false,
                enableTrafficNode: false,
                defaultPrefixSettings: { enableSubscriptions: false },
            });
            await storage.putAllSubscriptions([
                {
                    id: 'source',
                    url: 'https://upstream.example/sub',
                    enabled: true,
                    enableNodeCache: true,
                },
            ]);

            const jobs = [];
            const request = async (target = 'clash', params = '') => {
                const response = await handleMisubRequest({
                    request: new Request(
                        `https://misub.example/test-token?target=${target}&builtin=true&emoji=false&level=none${params}`,
                        {
                            headers: { 'User-Agent': 'Mihomo' },
                        }
                    ),
                    env,
                    waitUntil: (job) => jobs.push(job),
                });
                await Promise.all(jobs.splice(0));
                expect(response.status).toBe(200);
                return { headers: response.headers, content: await response.text() };
            };

            const legacyShare =
                'vless://11111111-2222-4333-8444-555555555555@upstream.example:443#URI-only';
            const fetchUpstream = vi.fn(async (request) => {
                const isClash = request.headers.get('User-Agent').includes('clash');
                return new Response(isClash ? sourceYaml : legacyShare);
            });
            vi.stubGlobal('fetch', fetchUpstream);

            // First fill the generic aggregate and protective caches with a different upstream representation.
            expect((await request('nodes')).content).toContain('URI-only');
            const fresh = await request();
            expect(fresh.headers.get('X-MiSub-Mode')).toBe('builtin-clash');
            expect(fresh.headers.get('X-MiSub-Clash-Node-Sources')).toBe('yaml=7, uri=0');
            checkFixture(fresh.content, false);
            expect(
                fetchUpstream.mock.calls.map(([request]) => request.headers.get('User-Agent'))
            ).toEqual(['v2rayN/7.23', 'clash-verge/v2.4.3']);
            expect((await request('nodes')).content).toContain('URI-only');
            expect(fetchUpstream).toHaveBeenCalledTimes(2);

            const toggle = await request('clash', '&udp=true&scv=true&tfo=true&rdns=false');
            const toggled = yaml.load(toggle.content).proxies;
            expect(toggled.find((proxy) => proxy.type === 'ss')).toMatchObject({
                udp: true,
                tfo: true,
            });
            expect(toggled.find((proxy) => proxy.network === 'xhttp')['skip-cert-verify']).toBe(
                true
            );
            expect(toggled[0]['remote-dns-resolve']).toBe(false);
            expect(toggle.headers.get('X-MiSub-Conversion-Warnings')).toContain(
                'override-request-udp='
            );
            expect(toggled.find((proxy) => proxy.type === 'socks5').udp).toBe(true);
            expect(
                yaml.load((await request('clash', '&scv=false')).content).proxies[2][
                    'skip-cert-verify'
                ]
            ).toBe(false);

            vi.stubGlobal(
                'fetch',
                vi.fn(async () => new Response('', { status: 403 }))
            );
            expect(yaml.load((await request()).content).proxies).toEqual(
                yaml.load(fresh.content).proxies
            );
            expect(fetch).not.toHaveBeenCalled();
            expect(yaml.load((await request('clash', '&refresh=1')).content).proxies).toEqual(
                yaml.load(fresh.content).proxies
            );
            expect(fetch).toHaveBeenCalledOnce();
            const share = await request('nodes');
            expect(share.content).not.toContain('wireguard://');
            expect(share.content).toContain('URI-only');
            const projected = await request('clash', '&preserve-clash=false');
            expect(
                yaml.load(projected.content).proxies.some((proxy) => proxy.type === 'wireguard')
            ).toBe(false);

            const sourceKey = buildSubscriptionNodeCacheKey({ id: 'source' });
            const clashSourceKey = buildSubscriptionNodeCacheKey({ id: 'source' }, true);
            const legacyKey = generateCacheKey('token', 'test-token');
            const clashKey = generateCacheKey('token', 'test-token', CLASH_SOURCE_CACHE_VARIANT);
            await storage.delete(clashSourceKey);
            await storage.delete(clashKey);
            await storage.put(sourceKey, { nodes: [wgUri], nodeCount: 1 });
            const legacySource = await request('clash', '&refresh=1');
            const legacyProxy = yaml.load(legacySource.content).proxies[0];
            expect(legacyProxy).toMatchObject({ ip: ipv4, ipv6 });
            expect(legacyProxy).not.toHaveProperty('remote-dns-resolve');

            await storage.delete(sourceKey);
            await storage.put(legacyKey, { nodes: wgUri, nodeCount: 1, timestamp: Date.now() });
            const legacy = await request();
            expect(legacy.headers.get('X-Cache-Status')).toBe('LEGACY-FALLBACK');
            expect(legacy.headers.get('X-MiSub-Conversion-Warnings')).toContain(
                'legacy-aggregate-cache=1'
            );
            expect(yaml.load(legacy.content).proxies[0]).toMatchObject({
                ip: ipv4,
                ipv6,
                'pre-shared-key': 'psk',
            });
        } finally {
            await worker.dispose();
        }
    },
    20000
);

it('writes supported health-check attributes at the top level in builtin, INI and YAML output', () => {
    const nodes = 'ss://YWVzLTEyOC1nY206Zml4dHVyZQ@198.51.100.5:443#Fixture';
    const allGroups = yaml.load(generateBuiltinClashConfig(nodes, { addFlagEmoji: false }))[
        'proxy-groups'
    ];
    const healthGroups = allGroups.filter((group) =>
        ['url-test', 'fallback', 'load-balance'].includes(group.type)
    );
    expect(healthGroups.map((group) => group.name)).toEqual(
        expect.arrayContaining(['♻️ 自动选择', '🔯 故障转移', '🌐 DNS 出口'])
    );
    for (const group of healthGroups) {
        expect(group).toMatchObject({ url: 'http://www.gstatic.com/generate_204', interval: 300 });
        expect(group).not.toHaveProperty('options');
        if (group.type === 'fallback') expect(group).not.toHaveProperty('tolerance');
    }

    const ini =
        '[Proxy Group]\nSelect = url-test, Fixture, url=http://example.com/ping, interval=20, tolerance=21, lazy=false\n[Rule]\nMATCH,Select';
    const iniGroup = yaml
        .load(
            renderClashFromIniTemplate(ini, {
                nodeList: nodes,
                addFlagEmoji: false,
            })
        )
        ['proxy-groups'].find((group) => group.name === 'Select');
    expect(iniGroup).toMatchObject({
        url: 'http://example.com/ping',
        interval: 20,
        tolerance: 21,
        lazy: false,
    });
    expect(iniGroup).not.toHaveProperty('options');

    const template = yaml.dump({
        'proxy-groups': [
            {
                name: 'Balance',
                type: 'load-balance',
                proxies: ['Fixture'],
                interval: 15,
                options: {
                    url: 'http://example.com/test',
                    interval: 30,
                    strategy: 'round-robin',
                    tolerance: 42,
                },
            },
        ],
        rules: ['MATCH,Balance'],
    });
    const [yamlGroup] = yaml.load(
        renderClashYamlProfileTemplate(template, nodes, {
            addFlagEmoji: false,
        })
    )['proxy-groups'];
    expect(yamlGroup).toMatchObject({
        url: 'http://example.com/test',
        interval: 15,
        strategy: 'round-robin',
    });
    expect(yamlGroup).not.toHaveProperty('tolerance');
    expect(yamlGroup).not.toHaveProperty('options');
});

it('uses the configured upstream UA and describes projections when Clash YAML is unavailable', async () => {
    const fetchUpstream = vi.fn(async (request) => {
        const ua = request.headers.get('User-Agent');
        if (ua === 'clash-verge/v2.4.3') return new Response('', { status: 403 });
        return new Response('socks5://198.51.100.5:443?udp=true#Fixture');
    });
    vi.stubGlobal('fetch', fetchUpstream);
    const context = {};
    const combinedNodeList = await generateCombinedNodeList(
        context,
        { enableFlagEmoji: false },
        'Mihomo',
        [
            { url: 'https://upstream.example/negotiated', name: 'Negotiated', enabled: true },
            {
                url: 'https://upstream.example/custom',
                name: 'Custom',
                customUserAgent: 'Custom-UA',
                enabled: true,
            },
        ],
        '',
        { preserveClash: true, preferClashSource: true }
    );
    const uaByPath = Object.fromEntries(
        ['/negotiated', '/custom'].map((path) => [
            path,
            fetchUpstream.mock.calls
                .filter(([request]) => new URL(request.url).pathname === path)
                .map(([request]) => request.headers.get('User-Agent')),
        ])
    );
    expect(uaByPath).toEqual({
        '/negotiated': ['clash-verge/v2.4.3', 'v2rayN/7.23'],
        '/custom': ['Custom-UA'],
    });
    expect(combinedNodeList.trim().split('\n')).toHaveLength(2);
    expect(context.clashSourceWarnings).toEqual({ 'upstream-returned-share-uris': 2 });

    const output = await ProcessorService.renderOutput({
        targetFormat: 'clash',
        combinedNodeList,
        subName: 'Fixture',
        config: {},
        builtinOptions: { clashSourceWarnings: context.clashSourceWarnings },
    });
    expect(output.headers['X-MiSub-Clash-Node-Sources']).toBe('yaml=0, uri=2');
    expect(output.headers['X-MiSub-Conversion-Warnings']).toContain(
        'upstream-returned-share-uris=2'
    );
    expect(yaml.load(output.content).proxies.every((proxy) => proxy.udp === true)).toBe(true);
});

it('keeps nonstandard WireGuard extensions and diagnoses target compatibility', async () => {
    const extension = { wnoise: 'quic', wnoisecount: '5', wnoisedelay: '5', wpayloadsize: '40-90' };
    const source = { ...wireguard, ...extension, 'remote-dns-resolve': false };
    const onClashWarning = vi.fn();
    const context = { clashNodeConfigs: { 0: { proxy: source } } };
    const content = generateProxiesOnly(wgUri, { ...context, onClashWarning });
    expect(yaml.load(content).proxies[0]).toMatchObject({
        ...extension,
        'remote-dns-resolve': false,
        dns: wireguard.dns,
    });
    expect(onClashWarning).toHaveBeenCalledExactlyOnceWith('wireguard-nonstandard-noise-options');
    expect(urlToClashProxy(convertClashProxyToUrl(vlessHttp))).not.toHaveProperty('encryption');

    const [hysteriaFromUri] = yaml.load(
        generateProxiesOnly(convertClashProxyToUrl(hysteria))
    ).proxies;
    expect(hysteriaFromUri).toMatchObject({
        alpn: hysteria.alpn,
        'auth-str': hysteria['auth-str'],
        'recv-window-conn': hysteria['recv-window-conn'],
    });
});

it.skipIf(!process.env.MIHOMO_BINARY)(
    'Mihomo issues the configured url-test, fallback and load-balance health requests',
    async () => {
        const types = ['url-test', 'fallback', 'load-balance'];
        const paths = new Set();
        let resolveRequests;
        const requests = new Promise((resolve) => {
            resolveRequests = resolve;
        });
        const server = createServer((request, response) => {
            paths.add(request.url);
            response.writeHead(204).end();
            if (types.every((type) => paths.has(`/${type}`))) resolveRequests();
        });
        server.listen(0, '127.0.0.1');
        await once(server, 'listening');

        const dir = mkdtempSync(join(tmpdir(), 'misub-mihomo-health-'));
        const path = join(dir, 'config.yaml');
        let timer;
        let child;
        let exited;
        let logs = '';
        try {
            const groups = types.map((type) =>
                renderClashProxyGroup({
                    name: type,
                    type,
                    proxies: ['Fixture Direct'],
                    options: {
                        url: `http://127.0.0.1:${server.address().port}/${type}`,
                        interval: 1,
                        lazy: false,
                    },
                })
            );
            writeFileSync(
                path,
                yaml.dump({
                    proxies: [{ name: 'Fixture Direct', type: 'direct' }],
                    'proxy-groups': groups,
                    rules: ['MATCH,url-test'],
                    dns: { enable: false },
                })
            );
            child = spawn(process.env.MIHOMO_BINARY, ['-d', dir, '-f', path], {
                stdio: ['ignore', 'pipe', 'pipe'],
            });
            child.stdout.on('data', (chunk) => {
                logs += chunk;
            });
            child.stderr.on('data', (chunk) => {
                logs += chunk;
            });
            exited = once(child, 'exit');
            await Promise.race([
                requests,
                exited.then(([code]) => {
                    throw new Error(`Mihomo exited (${code})\n${logs}`);
                }),
                new Promise((_, reject) => {
                    timer = setTimeout(
                        () => reject(new Error(`Missing health requests: ${[...paths]}\n${logs}`)),
                        8000
                    );
                }),
            ]);
            expect(paths).toEqual(new Set(types.map((type) => `/${type}`)));
        } finally {
            clearTimeout(timer);
            if (child) {
                child.kill();
                await exited;
            }
            await new Promise((resolve) => server.close(resolve));
            rmSync(dir, { recursive: true, force: true });
        }
    },
    12000
);
