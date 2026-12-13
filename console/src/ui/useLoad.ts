import { onBeforeUnmount, ref, shallowRef, toValue, watch, type Ref, type WatchSource } from 'vue'
import { errorMessage } from '../context'

// useLoad is the standard way for a console area to read its data: it runs
// read when key changes (and on load() for Retry), and only the latest
// request may set data, error or clear loading, so a slow, superseded
// answer never shows and never ends a newer request's spinner. loaded stays
// true across a reload, so LoadingRegion keeps the old content on screen.
export function useLoad<T>(key: WatchSource, read: () => Promise<T>, apply: (value: T) => void = () => {}) {
  const loading = ref(true), loaded = ref(false), error = ref('')
  const data = shallowRef<T>() as Ref<T | undefined>
  let seq = 0
  async function load() {
    const request = ++seq
    loading.value = true; error.value = ''
    try {
      const result = await read()
      if (request !== seq) return
      data.value = result; loaded.value = true; apply(result)
    } catch (e) { if (request === seq) error.value = errorMessage(e) }
    finally { if (request === seq) loading.value = false }
  }
  // supersede makes every request in flight stale (a key change or a write).
  const supersede = () => ++seq
  watch(() => JSON.stringify(toValue(key)), () => { void load() }, { immediate: true, flush: 'sync' })
  onBeforeUnmount(supersede)
  return { loading, loaded, error, data, load, supersede }
}
