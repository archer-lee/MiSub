import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { beforeEach, expect, it, vi } from 'vitest';
import { createI18n } from '../../src/i18n/index.js';
import { useDataStore } from '../../src/stores/useDataStore.js';
import SubscriptionEditModal from '../../src/components/modals/SubscriptionEditModal.vue';
import { useSubscriptionForms } from '../../src/composables/useSubscriptionForms.js';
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

it('shares the subscription form and saves a file only after confirmation', async () => {
    const addSubscription = vi.fn();
    const forms = useSubscriptionForms({ addSubscription, updateSubscription: vi.fn() });
    forms.openAdd();
    const draft = forms.editingSubscription.value;
    const wrapper = mount(SubscriptionEditModal, {
        props: { show: true, editingSubscription: draft, isNew: true, onConfirm: forms.handleSave },
        global: {
            plugins: [createI18n({ initialLocale: 'zh-CN' })],
            stubs: {
                Modal: {
                    template:
                        '<section><slot name="body"/><button id="save" @click="$emit(\'confirm\')" /></section>',
                },
            },
        },
    });
    expect(wrapper.get('#exclude-direct').element.checked).toBe(false);
    await wrapper.get('#sub-edit-name').setValue('My source');
    await wrapper.get('#exclude-direct').setValue(true);
    await wrapper.findAll('input[name="source-mode"]')[1].setValue();
    expect(wrapper.find('#sub-edit-url').exists()).toBe(false);
    expect(wrapper.find('#sub-edit-ua').exists()).toBe(false);
    await wrapper.get('#sub-edit-website').setValue('https://example.org');
    const text = 'proxies: [{name: Home, type: direct}]';
    const input = wrapper.get('#source-file');
    Object.defineProperty(input.element, 'files', { value: [new File([text], 'source.yaml')] });
    api.post.mockResolvedValueOnce({ data: { isClash: true, totalCount: 1 } });
    await input.trigger('change');
    await vi.waitFor(() => expect(wrapper.get('[role="status"]').text()).toContain('1'));
    expect(addSubscription).not.toHaveBeenCalled();
    await wrapper.get('#save').trigger('click');
    expect(addSubscription).toHaveBeenCalledTimes(1);
    const source = addSubscription.mock.calls[0][0];
    expect(source).toMatchObject({
        url: `upload://${source.id}`,
        uploadContent: text,
        name: 'My source',
        website: 'https://example.org',
        excludeDirect: true,
        nodeCount: 1,
    });
    wrapper.unmount();
});
