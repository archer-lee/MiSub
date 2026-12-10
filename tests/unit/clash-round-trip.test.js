/* @vitest-environment node */
import { spawnSync } from 'node:child_process';
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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
import { generateCombinedNodeList } from '../../functions/services/subscription-service.js';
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
    'http-opts': { method: 'GET', path: ['/x'], headers: { Host: ['example.com'] } },
};
const vless = {
    ...endpoint,
    name: 'Fixture XHTTP',
    type: 'vless',
    uuid,
    tls: true,
    network: 'xhttp',
    fingerprint: 'aa'.repeat(32),
    alpn: ['h2'],
    encryption: 'none',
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
};
const sourceYaml = yaml.dump(
    { proxies: [wireguard, vmess, vless, vlessHttp, ss, hysteria] },
    { noRefs: true }
);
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
        'http-opts': { headers: { Host: ['example.com'] }, path: ['/x'] },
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
        headers: { Host: ['example.com'] },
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

            vi.stubGlobal(
                'fetch',
                vi.fn(async () => new Response(sourceYaml))
            );
            const fresh = await request();
            expect(fresh.headers.get('X-MiSub-Mode')).toBe('builtin-clash');
            checkFixture(fresh.content, false);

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
            expect(share.headers.get('X-MiSub-Conversion-Warnings')).toBe('no-share-uri=1');
            const projected = await request('clash', '&preserve-clash=false');
            expect(
                yaml.load(projected.content).proxies.some((proxy) => proxy.type === 'wireguard')
            ).toBe(false);

            await storage.put('node_cache_subscription_source', { nodes: [wgUri], nodeCount: 1 });
            const legacySource = await request('clash', '&refresh=1');
            expect(yaml.load(legacySource.content).proxies[0]).toMatchObject({ ip: ipv4, ipv6 });

            // An already-persisted URI cache can be rendered without fetching the original YAML.
            await storage.put('node_cache_token_test-token', {
                nodes: wgUri,
                nodeCount: 1,
                timestamp: Date.now(),
            });
            const legacy = await request();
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
