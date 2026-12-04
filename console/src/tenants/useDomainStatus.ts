import { ref, watch, type Ref } from 'vue'
import type { TenantDomainStatus } from '../api/client'
import { errorMessage, useServices } from '../context'
import type { RowStatus } from './domains'

// useDomainStatus probes the named tenant's domains through the system API
// and keeps the latest answer; a newer load wins over a slower older one.
export function useDomainStatus(name: Ref<string | undefined>) {
  const { api } = useServices()
  const domains = ref<TenantDomainStatus['domains']>([])
  const status = ref<Record<string, RowStatus>>({})
  const target = ref('')
  const managed = ref(false)
  const checking = ref(false)
  const error = ref('')
  let revision = 0

  async function load(refresh = false) {
    const n = name.value
    const rev = ++revision
    if (!n) return
    checking.value = true
    error.value = ''
    try {
      const r = await api.tenantDomainStatus(n, refresh)
      if (rev !== revision) return
      domains.value = r.domains
      target.value = r.cname_target
      managed.value = r.hosting_managed
      status.value = Object.fromEntries(r.domains.map((d) => [d.domain, { ok: d.ok, reason: d.reason }]))
    } catch (e) {
      if (rev !== revision) return
      domains.value = []
      status.value = {}
      error.value = errorMessage(e)
    } finally {
      if (rev === revision) checking.value = false
    }
  }

  watch(name, () => void load(), { immediate: true })
  return { domains, status, target, managed, checking, error, load }
}
