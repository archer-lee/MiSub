/* @vitest-environment node */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Miniflare } from 'miniflare';
import { afterEach, expect, it, vi } from 'vitest';
import yaml from 'js-yaml';
import { handleMisubRequest } from '../../functions/modules/subscription/main-handler.js';
import { renderSourceClashConfig } from '../../functions/modules/subscription/source-clash-config.js';
import { handleParseSubscription } from '../../functions/modules/parse-subscription-handler.js';
import { generateCombinedNodeList } from '../../functions/services/subscription-service.js';
import { generateProxiesOnly } from '../../functions/modules/subscription/builtin-clash-generator.js';
import { exportShareUriList } from '../../functions/utils/clash-proxy.js';
import { fetchSubscriptionNodes } from '../../functions/modules/subscription/node-fetcher.js';
import { SettingsCache, StorageFactory } from '../../functions/storage-adapter.js';

const main = `
mixed-port: 7890
allow-lan: false
dns:
  enable: false
  nameserver: [1.1.1.1]
proxies:
  - { name: A, type: trojan, password: sample, server: a.example.org, port: 443, udp: false, skip-cert-verify: false, alpn: [h2] }
  - { name: LocalExit, type: direct, udp: false }
proxy-groups:
  - { name: Select, type: select, proxies: [A, LocalExit, DIRECT] }
rules:
  - DOMAIN,one.example.org,A
  - DOMAIN,local.example.org,LocalExit
  - MATCH,Select
`;
const other = `
mixed-port: 7899
allow-lan: true
ipv6: true
dns:
  enable: true
  nameserver: [1.1.1.1, 8.8.8.8]
  enhanced-mode: fake-ip
proxies:
  - { name: A, type: trojan, password: sample, server: b.example.org, port: 443 }
  - { name: LocalExit, type: direct }
proxy-groups:
  - { name: Select, type: select, proxies: [REJECT] }
  - { name: Backup, type: select, proxies: [A, LocalExit] }
rules:
  - DOMAIN,one.example.org,REJECT
  - DOMAIN,two.example.org,A
  - MATCH,REJECT
`;

afterEach(() => {
    vi.unstubAllGlobals();
    SettingsCache.clear();
});

it('validates file sources separately from node imports', async () => {
    const response = await handleParseSubscription(
        new Request('https://example.org', {
            method: 'POST',
            body: JSON.stringify({ content: main, asSubscription: true }),
        })
    );
    expect((await response.json()).data).toEqual({ isClash: true, totalCount: 2 });
});

it.each(['kv', 'd1'])(
    'keeps source configs and reference mappings across %s cache hits',
    async (type) => {
        const worker = new Miniflare({
            script: 'export default {fetch: () => new Response("ok")}',
            modules: true,
            kvNamespaces: ['MISUB_KV'],
            d1Databases: ['MISUB_DB'],
        });
        try {
            const env = { MISUB_KV: await worker.getKVNamespace('MISUB_KV') };
            if (type === 'd1') {
                env.MISUB_DB = await worker.getD1Database('MISUB_DB');
                const schema = readFileSync(new URL('../../schema.sql', import.meta.url), 'utf8');
                await env.MISUB_DB.batch(
                    schema
                        .split(';')
                        .map((s) => s.trim())
                        .filter(Boolean)
                        .map((s) => env.MISUB_DB.prepare(s))
                );
            }
            const storage = StorageFactory.createAdapter(env, type);
            await storage.put('worker_settings_v1', {
                storageType: type,
                profileToken: 'access',
                enableFlagEmoji: true,
                builtinSkipCertVerify: true,
                enableTrafficNode: false,
                defaultPrefixSettings: { enableSubscriptions: true },
                subconverter: { engineMode: 'external' },
            });
            await storage.putAllSubscriptions([
                {
                    id: 'remote',
                    name: 'Airport',
                    enabled: true,
                    enableNodeCache: true,
                    url: 'https://upstream.example/sub',
                },
                {
                    id: 'file',
                    name: 'Local',
                    enabled: true,
                    url: 'upload://file',
                    uploadContent: other,
                },
            ]);
            await storage.putAllProfiles(
                ['merge', 'original', 'missing', 'local'].map((id) => ({
                    id,
                    name: id,
                    enabled: true,
                    subscriptions: ['file', 'remote'],
                    transformConfigMode: id === 'merge' ? 'merge' : 'original',
                    primarySubscriptionId:
                        id === 'local' ? 'file' : id === 'missing' ? 'gone' : 'remote',
                }))
            );
            const upstream = vi.fn(async () => new Response(main));
            vi.stubGlobal('fetch', upstream);
            const request = async (id, extra = '') => {
                const jobs = [];
                const response = await handleMisubRequest({
                    request: new Request(
                        `https://misub.example/access/${id}?target=clash&emoji=false${extra}`,
                        {
                            headers: { 'User-Agent': 'Mihomo' },
                        }
                    ),
                    env,
                    waitUntil: (job) => jobs.push(job),
                });
                await Promise.all(jobs);
                return response;
            };
            const fresh = await request('merge', '&rename=A@Changed&udp=true&scv=true&tfo=true');
            const content = await fresh.text();
            expect(fresh.status, content).toBe(200);
            const result = yaml.load(content);
            expect(result).toMatchObject({
                'mixed-port': 7890,
                'allow-lan': false,
                ipv6: true,
                dns: {
                    enable: false,
                    nameserver: ['1.1.1.1', '8.8.8.8'],
                    'enhanced-mode': 'fake-ip',
                },
                'proxy-groups': [
                    { name: 'Select', proxies: ['A', 'LocalExit', 'DIRECT'] },
                    { name: 'Backup', proxies: ['A (2)', 'LocalExit (2)'] },
                ],
                rules: [
                    'DOMAIN,one.example.org,A',
                    'DOMAIN,local.example.org,LocalExit',
                    'DOMAIN,two.example.org,A (2)',
                    'MATCH,Select',
                ],
            });
            expect(result.proxies).toEqual([
                { ...yaml.load(other).proxies[0], name: 'A (2)' },
                { name: 'LocalExit (2)', type: 'direct' },
                ...yaml.load(main).proxies,
            ]);
            expect(await (await request('merge')).text()).toBe(content);
            expect(upstream).toHaveBeenCalledTimes(1);
            const original = yaml.load(await (await request('original')).text());
            expect(original.rules).toEqual(yaml.load(main).rules);
            expect(original.dns).toEqual(yaml.load(main).dns);
            expect(original.proxies).toEqual(result.proxies);
            expect((await request('missing')).status).toBe(422);
            expect(yaml.load(await (await request('local')).text())['mixed-port']).toBe(7899);
            upstream.mockImplementation(async () => new Response('', { status: 403 }));
            expect(await (await request('merge', '&refresh=1')).text()).toBe(content);
            // Change the source option while the remote is offline. Cached nodes
            // must respect the current selection and keep unrelated sources intact.
            const remote = await storage.getSubscriptionById('remote');
            await storage.putAllSubscriptions(
                (await storage.getAllSubscriptions()).map((s) =>
                    s.id === remote.id ? { ...s, excludeDirect: true } : s
                )
            );
            const filtered = yaml.load(await (await request('merge', '&refresh=1')).text());
            expect(filtered.proxies.filter((p) => p.type === 'direct')).toEqual([
                { name: 'LocalExit', type: 'direct' },
            ]);
            expect(filtered['proxy-groups'][0].proxies).toEqual(['A', 'DIRECT']);
            expect(filtered.rules).toContain('DOMAIN,local.example.org,DIRECT');
            if (process.env.MIHOMO_BINARY) {
                const dir = mkdtempSync(join(tmpdir(), 'misub-merge-'));
                try {
                    const path = join(dir, 'config.yaml');
                    writeFileSync(path, content);
                    const run = spawnSync(
                        process.env.MIHOMO_BINARY,
                        ['-d', dir, '-t', '-f', path],
                        { encoding: 'utf8', timeout: 5000 }
                    );
                    expect(run.status, run.stdout + run.stderr).toBe(0);
                } finally {
                    rmSync(dir, { recursive: true, force: true });
                }
            }
        } finally {
            await worker.dispose();
        }
    },
    20000
);

it('keeps providers atomic, ignores URI renames and removes filtered node references', () => {
    const primary = {
        'rule-providers': { shared: { type: 'http', url: 'https://primary.example/rules' } },
        'proxy-groups': [{ name: 'Choice', type: 'select', proxies: ['A', 'B'] }],
        rules: ['IP-CIDR,192.0.2.0/24,A,no-resolve', 'DOMAIN,filtered.example,B', 'MATCH,Choice'],
    };
    const secondary = {
        'rule-providers': {
            shared: { path: './other.yaml', url: 'https://secondary.example/rules' },
            extra: { type: 'file', path: './extra.yaml' },
        },
        rules: ['RULE-SET,extra,DIRECT'],
    };
    const output = renderSourceClashConfig('trojan://sample@a.example.org:443#Renamed', {
        sourceClash: {
            merge: true,
            sources: [
                { id: '1', config: primary, names: ['A', 'B'] },
                { id: '2', config: secondary, names: [] },
            ],
        },
        clashNodeConfigs: { 0: { sourceId: '1', proxy: yaml.load(main).proxies[0] } },
        addFlagEmoji: false,
    });
    const result = yaml.load(output);
    expect(result['rule-providers']).toEqual({
        shared: primary['rule-providers'].shared,
        extra: secondary['rule-providers'].extra,
    });
    expect(result['proxy-groups'][0].proxies).toEqual(['A']);
    expect(result.rules).toEqual([
        'IP-CIDR,192.0.2.0/24,A,no-resolve',
        'RULE-SET,extra,DIRECT',
        'MATCH,Choice',
    ]);
    expect(primary['proxy-groups'][0].proxies).toEqual(['A', 'B']);
});

it.each([false, true])('keeps original names, suffixes and metadata with merge=%s', (merge) => {
    const name = '🇭🇰 Hong Kong + 01';
    const names = [name, name, `${name} (2)`];
    const nodes = names.map((name, i) => ({
        ...yaml.load(main).proxies[0],
        name,
        metadata: { note: 'original' },
        server: `node${i}.example.org`,
    }));
    const output = renderSourceClashConfig(
        nodes.map(() => 'trojan://sample@a.example.org:443#Other').join('\n'),
        {
            sourceClash: {
                merge,
                sources: [
                    { id: 'primary', names: names.slice(1), config: {} },
                    { id: 'extra', names: [name], config: {} },
                ],
            },
            clashNodeConfigs: nodes.map((proxy, i) => ({
                proxy,
                sourceId: i ? 'primary' : 'extra',
            })),
            enableUdp: true,
            skipCertVerify: true,
            enableTfo: true,
            addFlagEmoji: true,
        }
    );
    expect(yaml.load(output).proxies).toEqual([
        { ...nodes[0], name: `${name} (3)` },
        nodes[1],
        nodes[2],
    ]);
    expect(nodes[0].name).toBe(name);
});

it.each([false, true])(
    'filters direct by type for preview and built-in Clash, excludeDirect=%s',
    async (excludeDirect) => {
        const uploadContent = yaml.dump({
            proxies: [
                { name: 'Home', type: 'direct', 'interface-name': 'eth0' },
                { name: 'Office', type: 'direct' },
                { ...yaml.load(main).proxies[0], name: '直连专线' },
            ],
        });
        const sub = {
            id: 'local',
            url: 'upload://local',
            uploadContent,
            enabled: true,
            excludeDirect,
            exclude: 'keep:proto:trojan',
        };
        const preview = await fetchSubscriptionNodes(
            sub.url,
            'test',
            'Mihomo',
            null,
            false,
            sub.exclude,
            null,
            false,
            false,
            false,
            uploadContent,
            excludeDirect
        );
        const expected = excludeDirect ? ['直连专线'] : ['Home', 'Office', '直连专线'];
        expect(preview.nodes.map((node) => node.name)).toEqual(expected);
        const context = {};
        const nodes = await generateCombinedNodeList(
            context,
            { enableFlagEmoji: false },
            'Mihomo',
            [sub],
            '',
            {
                preserveClash: true,
                preferClashSource: true,
                enableSubscriptions: false,
                operators: [{ type: 'dedup', params: {} }],
            }
        );
        const output = yaml.load(
            generateProxiesOnly(nodes, {
                clashNodeConfigs: context.clashNodeConfigs,
                addFlagEmoji: false,
            })
        );
        expect(output.proxies.map((node) => node.name)).toEqual(expected);
        if (!excludeDirect)
            expect(output.proxies[0]).toEqual({
                name: 'Home',
                type: 'direct',
                'interface-name': 'eth0',
            });
        expect(exportShareUriList(nodes, context.clashNodeConfigs).trim()).toMatch(
            /^trojan:\/\/[^\n]+$/
        );
    }
);

it('accepts a file with only a named direct outbound', async () => {
    const response = await handleParseSubscription(
        new Request('https://example.org', {
            method: 'POST',
            body: JSON.stringify({
                content: 'proxies: [{type: direct, name: Home}]',
                asSubscription: true,
            }),
        })
    );
    expect((await response.json()).data).toEqual({ isClash: true, totalCount: 1 });
});
