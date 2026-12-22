import { flushPromises, type VueWrapper } from '@vue/test-utils'
import { expect, vi } from 'vitest'

// Reka portals the menu into the document, outside the mounted form.
export async function pickOption(wrapper: VueWrapper, id: string, text: string, result: string) {
  await wrapper.get('#' + id).setValue(text)
  const option = () => [...document.querySelectorAll<HTMLElement>('[role=option]:not([data-disabled]):not([aria-disabled=true])')].find(o => o.textContent?.includes(result))
  await vi.waitFor(() => expect(option(), result).toBeDefined(), { timeout: 3000 })
  option()!.click()
  await flushPromises()
}
