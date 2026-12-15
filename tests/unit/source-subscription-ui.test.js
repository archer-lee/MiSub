import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { beforeEach, expect, it, vi } from 'vitest';
import { createI18n } from '../../src/i18n/index.js';
import { useDataStore } from '../../src/stores/useDataStore.js';
import ProfileModal from '../../src/components/modals/ProfileModal.vue';
import { saveUploadedSources } from '../../src/utils/uploaded-sources.js';
import { api } from '../../src/lib/http.js';

vi.mock('../../src/lib/http.js', () => ({ api: { post: vi.fn() } }));
beforeEach(() => setActivePinia(createPinia()));

it('stores separate file sources and selects the primary by ID, not by file name', async () => {
    api.post.mockResolvedValue({ data: { isClash: true, totalCount: 1 } });
    const files = ['A', 'B'].map((name) => new File([`proxies: [${name}]`], name + '.yaml'));
    await saveUploadedSources(files, '');
    const sources = useDataStore().subscriptions;
    expect(sources.map((s) => s.uploadContent)).toEqual(['proxies: [A]', 'proxies: [B]']);
    const wrapper = mount(ProfileModal, {
        props: {
            show: true,
            allSubscriptions: sources,
            allManualNodes: [],
            profile: {
                name: 'Group',
                subscriptions: sources.map((s) => s.id),
                manualNodes: [],
                transformConfigMode: 'global',
            },
        },
        global: {
            plugins: [createI18n({ initialLocale: 'zh-CN' })],
            stubs: {
                Modal: {
                    template:
                        '<section><slot name="body"/><button id="save" @click="$emit(\'confirm\')" /></section>',
                },
                SubscriptionSelector: true,
                NodeSelector: true,
                OperatorChain: true,
                TransformSelector: true,
            },
        },
    });
    const scheme = wrapper
        .findAll('select')
        .find((el) => el.find('option[value="merge"]').exists());
    await scheme.setValue('merge');
    await flushPromises();
    expect(wrapper.get('#primary-sub').element.value).toBe(sources[0].id);
    await wrapper.get('#primary-sub').setValue(sources[1].id);
    await wrapper.get('#save').trigger('click');
    expect(wrapper.emitted('save')[0][0]).toMatchObject({
        transformConfigMode: 'merge',
        primarySubscriptionId: sources[1].id,
    });
    wrapper.unmount();
});

it('does not partially save an invalid upload batch', async () => {
    api.post
        .mockResolvedValueOnce({ data: { isClash: true, totalCount: 1 } })
        .mockResolvedValueOnce({ data: { isClash: false, totalCount: 0 } });
    await expect(
        saveUploadedSources([new File(['test'], 'a'), new File(['bad'], 'b')], '')
    ).rejects.toThrow();
    expect(useDataStore().subscriptions).toHaveLength(0);
});
