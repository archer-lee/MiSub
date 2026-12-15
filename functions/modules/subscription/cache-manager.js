import {
    getCache,
    triggerBackgroundRefresh,
    createCacheHeaders,
    isLikelyPartialAggregateNodeList,
    isSuspiciousNodeCountDrop,
} from '../../services/node-cache-service.js';

const refreshDebounce = new Map();
const DEBOUNCE_TIME = 10000;

function countCachedNodes(cachedData) {
    const declaredCount = Number(cachedData?.nodeCount);
    if (Number.isFinite(declaredCount)) return declaredCount;
    return String(cachedData?.nodes || '')
        .split('\n')
        .filter((line) => line.trim()).length;
}

function hasUsableCachedNodes(cachedData) {
    return Boolean(String(cachedData?.nodes || '').trim()) && countCachedNodes(cachedData) > 0;
}

function isCacheFarBelowExpected(cachedData, expectedNodeCount) {
    const expected = Number(expectedNodeCount);
    if (!Number.isFinite(expected) || expected < 10) return false;
    const cached = countCachedNodes(cachedData);
    return cached / expected < 0.3;
}

function populateCachedStats(context, cachedNodeCount, targetMisubsCount) {
    if (!context) return;
    context.generationStats = {
        totalNodes: cachedNodeCount,
        sourceCount: targetMisubsCount,
        successCount: cachedNodeCount,
        failCount: 0,
        duration: 0,
    };
}

export async function resolveNodeListWithCache({
    storageAdapter,
    cacheKey,
    forceRefresh,
    refreshNodes,
    context,
    targetMisubsCount,
    expectedNodeCount = 0,
    requireClashSource,
    legacyCacheKey,
}) {
    const { data: cachedData, status: cacheStatus } = forceRefresh
        ? { data: null, status: 'miss' }
        : await getCache(storageAdapter, cacheKey);

    let combinedNodeList;
    let clashConfigs;
    let clashNodeConfigs;
    let clashSourceWarnings;
    let cacheHeaders = {};
    const cacheLooksIncomplete =
        cachedData &&
        (isCacheFarBelowExpected(cachedData, expectedNodeCount) ||
            isLikelyPartialAggregateNodeList(cachedData.nodes));
    const canUseCachedData =
        cachedData && (!requireClashSource || Object.hasOwn(cachedData.clashConfigs || {}, requireClashSource)) && hasUsableCachedNodes(cachedData) && !cacheLooksIncomplete;

    if (cacheLooksIncomplete) {
        console.warn(
            `[Cache] Ignoring incomplete aggregate cache (${countCachedNodes(cachedData)} cached vs ${expectedNodeCount} expected nodes)`
        );
    }

    if (cacheStatus === 'fresh' && canUseCachedData) {
        const cachedNodeCount = countCachedNodes(cachedData);
        combinedNodeList = cachedData.nodes;
        clashConfigs = cachedData.clashConfigs;
        clashNodeConfigs = cachedData.clashNodeConfigs;
        clashSourceWarnings = cachedData.clashSourceWarnings;
        cacheHeaders = createCacheHeaders('HIT', cachedNodeCount);
        populateCachedStats(context, cachedNodeCount, targetMisubsCount);
    } else if (canUseCachedData && (cacheStatus === 'stale' || cacheStatus === 'expired')) {
        const cachedNodeCount = countCachedNodes(cachedData);
        combinedNodeList = cachedData.nodes;
        clashConfigs = cachedData.clashConfigs;
        clashNodeConfigs = cachedData.clashNodeConfigs;
        clashSourceWarnings = cachedData.clashSourceWarnings;
        cacheHeaders = createCacheHeaders('REFRESHING', cachedNodeCount);

        const lastRun = refreshDebounce.get(cacheKey);
        if (!lastRun || Date.now() - lastRun > DEBOUNCE_TIME) {
            refreshDebounce.set(cacheKey, Date.now());
            triggerBackgroundRefresh(context, () => refreshNodes(true));
        }

        populateCachedStats(context, cachedNodeCount, targetMisubsCount);
    } else {
        combinedNodeList = await refreshNodes(false);
        clashConfigs = context?.clashConfigs;
        clashNodeConfigs = context?.clashNodeConfigs;
        clashSourceWarnings = context?.clashSourceWarnings;
        const freshCount = countCachedNodes({ nodes: combinedNodeList });
        cacheHeaders = createCacheHeaders('MISS', freshCount);

        // A legacy URI cache can bridge a failed upgrade, but never block a fresh YAML fetch.
        const stats = context?.generationStats;
        const needsFallback =
            !stats?.upstreamSuccessCount ||
            isCacheFarBelowExpected({ nodeCount: freshCount }, expectedNodeCount);
        if (legacyCacheKey && needsFallback) {
            const { data: legacy } = await getCache(storageAdapter, legacyCacheKey);
            if (
                hasUsableCachedNodes(legacy) &&
                !isLikelyPartialAggregateNodeList(legacy.nodes) &&
                !isCacheFarBelowExpected(legacy, expectedNodeCount)
            ) {
                const legacyCount = countCachedNodes(legacy);
                const hasBetterLegacyCache =
                    !freshCount ||
                    isSuspiciousNodeCountDrop(legacyCount, freshCount) ||
                    (!stats?.successCount && legacyCount >= freshCount);
                if (hasBetterLegacyCache) {
                    combinedNodeList = legacy.nodes;
                    clashNodeConfigs = legacy.clashNodeConfigs;
                    clashSourceWarnings = { 'legacy-aggregate-cache': 1 };
                    cacheHeaders = createCacheHeaders('LEGACY-FALLBACK', legacyCount);
                    populateCachedStats(context, legacyCount, targetMisubsCount);
                }
            }
        }
    }

    return {
        combinedNodeList,
        cacheHeaders,
        cacheStatus,
        ...(clashConfigs && { clashConfigs }),
        ...(clashNodeConfigs && { clashNodeConfigs }),
        ...(clashSourceWarnings && { clashSourceWarnings }),
    };
}
