import { computed, type WritableComputedRef } from 'vue'
import { useRoute, useRouter } from 'vue-router'

// useTabQuery keeps a page's selected tab in ?tab=, so a reload or a shared
// link returns to it. The fallback tab leaves the query out.
export function useTabQuery<T extends string>(tabs: readonly T[], fallback: T): WritableComputedRef<T> {
  const route = useRoute()
  const router = useRouter()
  return computed<T>({
    get() {
      const v = route.query.tab
      return typeof v === 'string' && (tabs as readonly string[]).includes(v) ? (v as T) : fallback
    },
    set(tab) {
      const query = { ...route.query }
      if (tab === fallback) delete query.tab
      else query.tab = tab
      void router.replace({ query })
    },
  })
}
