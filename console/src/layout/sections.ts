// The one list of console sections: the sidebar renders it and the router
// adds a route for every planned entry. Shipping a slice later means flipping
// its status to 'live' and giving it a real page.

export interface Planned {
  planned: 'slice 4' | 'slice 5' | 'slice 6' | 'later'
  api: string[]
}

export interface Section {
  key: string // route name
  label: string // i18n key
  group?: string // i18n key; undefined = top of the sidebar
  path: string // relative to /t/:tenant/, '' for home
  status: 'live' | Planned
  systemOnly?: boolean
}

export const sections: Section[] = [
  { key: 'home', label: 'nav.home', path: '', status: 'live' },
  { key: 'applications', label: 'nav.applications', group: 'navGroup.applications', path: 'applications', status: 'live' },
  { key: 'apis', label: 'nav.apis', group: 'navGroup.applications', path: 'apis', status: 'live' },
  { key: 'connections', label: 'nav.connections', group: 'navGroup.authentication', path: 'connections', status: 'live' },
  { key: 'passwordless-email', label: 'phone.passwordlessEmail', group: 'navGroup.authentication', path: 'passwordless/email', status: 'live' },
  { key: 'passwordless-sms', label: 'phone.passwordlessSMS', group: 'navGroup.authentication', path: 'passwordless/sms', status: 'live' },
  { key: 'social', label: 'nav.social', group: 'navGroup.authentication', path: 'social', status: 'live' },
  { key: 'enterprise', label: 'nav.enterprise', group: 'navGroup.authentication', path: 'enterprise', status: 'live' },
  { key: 'self-service', label: 'nav.selfService', group: 'navGroup.authentication', path: 'self-service', status: 'live' },
  {
    key: 'users',
    label: 'nav.users',
    group: 'navGroup.userManagement',
    path: 'users',
    status: 'live',
  },
  { key: 'roles', label: 'nav.roles', group: 'navGroup.userManagement', path: 'roles', status: 'live' },
  { key: 'groups', label: 'nav.groups', group: 'navGroup.userManagement', path: 'groups', status: 'live' },
  { key: 'organizations', label: 'nav.organizations', group: 'navGroup.userManagement', path: 'organizations', status: 'live' },
  { key: 'attack-protection', label: 'nav.attackProtection', group: 'navGroup.security', path: 'attack-protection', status: 'live' },
  { key: 'mfa', label: 'nav.mfa', group: 'navGroup.security', path: 'mfa', status: 'live' },
  { key: 'network-acls', label: 'nav.networkAcls', group: 'navGroup.security', path: 'network-acls', status: 'live' },
  { key: 'encryption-keys', label: 'nav.encryptionKeys', group: 'navGroup.security', path: 'encryption-keys', status: 'live' },
  { key: 'actions', label: 'nav.actions', group: 'navGroup.actions', path: 'actions', status: 'live' },
  { key: 'forms', label: 'nav.forms', group: 'navGroup.actions', path: 'forms', status: 'live' },
  { key: 'branding', label: 'nav.branding', group: 'navGroup.branding', path: 'branding', status: 'live' },
  { key: 'phone-templates', label: 'phone.templates', group: 'navGroup.branding', path: 'phone-templates', status: 'live' },
  { key: 'emails', label: 'nav.emails', group: 'navGroup.branding', path: 'emails', status: 'live' },
  { key: 'custom-domains', label: 'nav.customDomains', group: 'navGroup.branding', path: 'custom-domains', status: 'live' },
  { key: 'logs', label: 'nav.logs', group: 'navGroup.monitoring', path: 'logs', status: 'live' },
  { key: 'log-streams', label: 'monitor.streams', group: 'navGroup.monitoring', path: 'log-streams', status: 'live' },
  { key: 'event-streams', label: 'events.title', group: 'navGroup.monitoring', path: 'event-streams', status: 'live' },
  { key: 'actions-logs', label: 'monitor.actionsLogs', group: 'navGroup.monitoring', path: 'actions-logs', status: 'live' },
  { key: 'settings', label: 'nav.settings', group: 'navGroup.settings', path: 'settings', status: 'live' },
  { key: 'email-provider', label: 'nav.emailProvider', group: 'navGroup.settings', path: 'email-provider', status: 'live' },
  { key: 'phone-provider', label: 'nav.phoneProvider', group: 'navGroup.settings', path: 'phone-provider', status: 'live' },
  { key: 'operators', label: 'nav.operators', group: 'navGroup.system', path: 'operators', status: 'live', systemOnly: true },
]

export function isPlanned(s: Section): s is Section & { status: Planned } {
  return s.status !== 'live'
}

/** The sections to list for a tenant; system-only ones need the reserved tenant. */
export function visibleSections(reserved: boolean): Section[] {
  return sections.filter((s) => reserved || !s.systemOnly)
}

/** The catalog key naming when a planned section ships, e.g. 'plannedWhen.slice4'. */
export function plannedWhenKey(p: Planned): string {
  return 'plannedWhen.' + p.planned.replace(' ', '')
}
