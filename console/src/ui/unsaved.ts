import { watch, type Ref } from 'vue'

// useUnsaved tracks whether an editor differs from what was last loaded or
// saved. snapshot serializes the editor's state; the baseline is taken
// whenever loaded turns true, and again by markClean after a save.
export function useUnsaved(loaded: Ref<boolean>, snapshot: () => string): { isDirty: () => boolean; markClean: () => void } {
  let baseline = ''
  const markClean = () => {
    baseline = snapshot()
  }
  watch(loaded, (v) => {
    if (v) markClean()
  }, { immediate: true, flush: 'post' })
  return { isDirty: () => loaded.value && snapshot() !== baseline, markClean }
}
