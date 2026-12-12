import { defineStore } from 'pinia'
import type { Api, SystemTenant, TenantCreate, TenantUpdate } from '../api/client'

// The tenants the operator manages, for the switcher and every
// tenant-scoped page.
export const useTenantsStore = defineStore('tenants', {
  state: () => ({
    list: [] as SystemTenant[],
    loaded: false,
    // loading is true while a list request is in flight (the menu's spinner).
    loading: false,
    error: '',
    revision: 0,
  }),
  actions: {
    async load(api: Api): Promise<void> {
      const revision = ++this.revision
      this.loading = true
      try {
        const list = await api.listTenants()
        if (revision !== this.revision) return
        this.list = list
        this.error = ''
      } catch (e) {
        if (revision !== this.revision) return
        this.list = []
        this.error = e instanceof Error ? e.message : String(e)
      } finally {
        if (revision === this.revision) { this.loaded = true; this.loading = false }
      }
    },

    find(name: string): SystemTenant | undefined {
      return this.list.find((t) => t.name === name)
    },

    // first is where /admin/ leads: the first tenant that is not the system
    // tenant, or the system tenant when it is alone.
    first(): SystemTenant | undefined {
      return this.list.find((t) => !t.reserved) ?? this.list[0]
    },

    async create(api: Api, body: TenantCreate): Promise<SystemTenant> {
      const t = await api.createTenant(body)
      this.list = [...this.list, t].sort((a, b) => a.name.localeCompare(b.name))
      return t
    },

    async update(api: Api, name: string, body: TenantUpdate): Promise<SystemTenant> {
      const t = await api.updateTenant(name, body)
      this.list = this.list.map((item) => (item.name === name ? t : item))
      return t
    },

    async remove(api: Api, name: string): Promise<void> {
      await api.deleteTenant(name)
      this.list = this.list.filter((item) => item.name !== name)
    },
  },
})

export type TenantsStore = ReturnType<typeof useTenantsStore>
