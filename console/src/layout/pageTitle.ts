import { onBeforeUnmount, onMounted, watch, type Ref } from 'vue'

// usePageTitle names the browser tab after what the page shows: the open
// dialog's title, the page heading and the tenant, then the console's own
// name. After a navigation to another page it moves focus to the new
// heading, so a screen reader announces the page and Tab starts from it.
// Opening or closing a route modal (a child path) leaves focus to the
// dialog, which takes it and gives it back itself.
export function usePageTitle(path: Ref<string>, tenant: Ref<string | undefined>) {
  const base = document.title
  let frame = 0
  let pending = false
  let deadline = 0
  let observer: MutationObserver | undefined

  function text(el: Element | null | undefined): string {
    return el?.textContent?.replace(/\s+/g, ' ').trim() ?? ''
  }

  function update() {
    frame = 0
    const dialog = document.querySelector('[role=dialog]')
    const heading = document.querySelector<HTMLElement>('#main h1')
    const parts: string[] = []
    for (const part of [text(dialog?.querySelector('h2')), text(heading), tenant.value ?? '']) {
      if (part && !parts.some((p) => p.toLowerCase() === part.toLowerCase())) parts.push(part)
    }
    const title = [...parts, base].join(' · ')
    if (document.title !== title) document.title = title
    if (!pending) return
    if (Date.now() > deadline || dialog) {
      pending = false
      return
    }
    if (!heading) return
    pending = false
    // Leave focus alone if the operator already moved it into the page.
    const active = document.activeElement
    if (active && active !== document.body && heading.closest('#main')?.contains(active)) return
    if (!heading.hasAttribute('tabindex')) heading.setAttribute('tabindex', '-1')
    heading.focus({ preventScroll: true })
  }

  function schedule() {
    if (!frame) frame = requestAnimationFrame(update)
  }

  watch(path, (to, from) => {
    if (from !== undefined && !to.startsWith(from + '/') && !from.startsWith(to + '/')) {
      pending = true
      deadline = Date.now() + 3000
    }
    schedule()
  })
  watch(tenant, schedule)

  onMounted(() => {
    observer = new MutationObserver(schedule)
    observer.observe(document.body, { childList: true, subtree: true, characterData: true })
    schedule()
  })
  onBeforeUnmount(() => {
    observer?.disconnect()
    if (frame) cancelAnimationFrame(frame)
    document.title = base
  })
}
