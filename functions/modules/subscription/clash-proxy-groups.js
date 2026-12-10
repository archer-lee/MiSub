const healthOptions = ['url', 'interval', 'lazy', 'timeout', 'max-failed-times', 'expected-status'];
const sharedOptions = [
    'hidden',
    'icon',
    'disable-udp',
    'interface-name',
    'routing-mark',
    'filter',
    'exclude-filter',
    'exclude-type',
    'include-all',
    'include-all-proxies',
    'include-all-providers',
];
const healthTypes = new Set(['url-test', 'fallback', 'load-balance']);

export function renderClashProxyGroup(group) {
    const { options, ...result } = group;
    const hasHealthCheck = healthTypes.has(result.type);
    const fields = [...sharedOptions];
    if (hasHealthCheck) fields.push(...healthOptions);
    if (result.type === 'url-test') fields.push('tolerance');
    if (result.type === 'load-balance') fields.push('strategy');

    for (const field of fields) {
        // Explicit top-level values take precedence over internal options.
        const value = result[field] ?? options?.[field];
        if (value === undefined) continue;
        if (
            ['interval', 'timeout', 'max-failed-times', 'tolerance'].includes(field) &&
            typeof value === 'string' &&
            /^\d+$/.test(value)
        ) {
            result[field] = Number(value);
        } else if (
            [
                'lazy',
                'hidden',
                'disable-udp',
                'include-all',
                'include-all-proxies',
                'include-all-providers',
            ].includes(field) &&
            (value === 'true' || value === 'false')
        ) {
            result[field] = value === 'true';
        } else {
            result[field] = value;
        }
    }

    if (hasHealthCheck) {
        result.url ??= 'http://www.gstatic.com/generate_204';
        result.interval ??= 300;
    }
    return result;
}
