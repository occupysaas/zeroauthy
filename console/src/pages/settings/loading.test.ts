import { afterEach, describe, it } from 'vitest'
import { expectLoadingStates, openTab } from '../../test/mount'
import Settings from './TenantSettings.vue'
import RelyingPartyIds from './RelyingPartyIds.vue'
import AttackProtection from '../attack-protection/AttackProtection.vue'
import EncryptionKeys from '../encryption-keys/EncryptionKeys.vue'
import NetworkAcls from '../network-acls/NetworkAcls.vue'
import NetworkAclEdit from '../network-acls/NetworkAclEdit.vue'
import Operators from '../operators/List.vue'
import Mfa from '../security/Mfa.vue'

afterEach(() => { document.body.innerHTML = '' })

const active = '[role=tabpanel][data-state=active]'
const allTabs = (name: string) => ({ within: active, open: () => openTab(name) })

describe('security and settings loading states', () => {
  it('tenant settings (general)', () => expectLoadingStates(Settings, '/t/acme/settings', { within: active }))
  it.each(['Advanced', 'Signing keys', 'Custom signing keys'])('settings %s tab', (name) => expectLoadingStates(Settings, '/t/acme/settings', allTabs(name)))
  it('settings Domains tab (status check per domain)', () => expectLoadingStates(Settings, '/t/acme/settings', { ...allTabs('Domains'), tenant: { domains: ['login.acme.test'] } }))
  it('relying party IDs', () => expectLoadingStates(RelyingPartyIds, '/t/acme/settings/relying-party-ids'))
  it('attack protection (first panel)', () => expectLoadingStates(AttackProtection, '/t/acme/attack-protection', { within: active }))
  // IP blocks reads only when the operator checks an address.
  it('encryption keys', () => expectLoadingStates(EncryptionKeys, '/t/system/encryption-keys'))
  it('network ACLs', () => expectLoadingStates(NetworkAcls, '/t/acme/network-acls'))
  it('network ACL edit', () => expectLoadingStates(NetworkAclEdit, '/t/acme/network-acls/acl_1'))
  it('operators', () => expectLoadingStates(Operators, '/t/system/operators'))
  it('MFA', () => expectLoadingStates(Mfa, '/t/acme/mfa'))
})
