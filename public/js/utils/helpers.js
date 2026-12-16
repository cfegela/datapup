const ROLE_LABELS = {
    system_admin: 'System Admin',
    org_admin: 'Org Admin',
    user: 'Member',
};

export function roleLabel(role) {
    return ROLE_LABELS[role] || role;
}

export function roleBadgeClass(role) {
    if (role === 'system_admin') return 'badge-danger';
    if (role === 'org_admin') return 'badge-primary';
    return 'badge-success';
}

export function severityBadgeClass(severity) {
    if (severity === 'critical') return 'badge-danger';
    if (severity === 'high') return 'badge-warning';
    if (severity === 'medium') return 'badge-primary';
    return 'badge-cancelled';
}

export function alertStatusBadgeClass(status) {
    if (status === 'firing') return 'badge-danger';
    if (status === 'acknowledged') return 'badge-warning';
    return 'badge-success';
}

export function resourceTypeLabel(type) {
    const map = {
        worker: 'Worker',
        d1: 'D1 SQL',
        r2: 'R2 Bucket',
        durable_object: 'Durable Object',
        ai: 'Workers AI',
        zone: 'Zone',
    };
    return map[type] || type;
}

export function resourceTypeBadgeClass(type) {
    const map = {
        worker: 'badge-primary',
        d1: 'badge-success',
        r2: 'badge-warning',
        durable_object: 'badge-purple',
        ai: 'badge-danger',
        zone: 'badge-cancelled',
    };
    return map[type] || 'badge-cancelled';
}

export function confidenceBadgeClass(confidence) {
    if (confidence === 'high') return 'badge-success';
    if (confidence === 'manual') return 'badge-primary';
    if (confidence === 'medium') return 'badge-warning';
    return 'badge-cancelled';
}

export function sortByLabel(items, getLabel) {
    return [...items].sort((a, b) =>
        String(getLabel(a) ?? '').localeCompare(String(getLabel(b) ?? ''), undefined, {
            sensitivity: 'base',
            numeric: true,
        })
    );
}
