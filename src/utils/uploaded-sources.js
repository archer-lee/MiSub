import { api } from '../lib/http.js';
import { t } from '../i18n/index.js';
import { useDataStore } from '../stores/useDataStore.js';
import { generateSubscriptionId } from './id.js';
import { readFilesAsText } from './importFile.js';

export async function parseUploadedSource(file, group) {
    const { text } = await readFilesAsText([file]);
    const result = await api.post('/api/parse_subscription', {
        content: text,
        asSubscription: true,
    });
    if (result.data?.isClash === false && !/\.ya?ml$/i.test(file.name)) return null;
    if (!result.data?.isClash || !result.data.totalCount) {
        throw new Error(t('fileImport.invalidSource'));
    }
    const id = generateSubscriptionId();
    return {
        id,
        name: file.name,
        url: `upload://${id}`,
        uploadContent: text,
        group: group || null,
        enabled: true,
        nodeCount: result.data.totalCount,
    };
}

export async function saveUploadedSources(files, group) {
    const store = useDataStore();
    const sources = [];
    for (const file of files) {
        const source = await parseUploadedSource(file, group);
        if (source) sources.push(source);
    }
    if (!sources.length) return 0; // Existing node import handles non-Clash batches.
    if (sources.length !== files.length) throw new Error(t('fileImport.invalidSource'));
    // Validate the entire batch before changing the store.
    for (const source of sources.reverse()) store.addSubscription(source);
    return sources.length;
}
