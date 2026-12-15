export function isUploadedSubscription(item) {
    return Boolean(
        item?.id && item.url === `upload://${item.id}` && typeof item.uploadContent === 'string'
    );
}

export function isSubscriptionSource(item) {
    return /^https?:\/\//i.test(item?.url || '') || isUploadedSubscription(item);
}
