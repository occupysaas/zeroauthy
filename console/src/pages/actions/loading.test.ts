import { afterEach, describe, expect, it } from 'vitest'
import { expectLoadingStates, expectReloadKeepsRows, mountAt, spinners } from '../../test/mount'
import Library from './Library.vue'
import Editor from './Editor.vue'
import Versions from './Versions.vue'
import TestPanel from './TestPanel.vue'
import Triggers from './Triggers.vue'
import TokenExchangeProfiles from './TokenExchangeProfiles.vue'
import ModuleLibrary from './modules/ModuleLibrary.vue'
import ModuleEditor from './modules/ModuleEditor.vue'
import ModuleVersions from './modules/ModuleVersions.vue'

afterEach(() => { document.body.innerHTML = '' })

const action = (status: string) => ({ id: 'a', name: 'Action a', supported_triggers: [{ id: 'post-login' }], code: '', dependencies: [], secrets: [], runtime: 'node22', status, all_changes_deployed: false, created_at: '2026-10-27', updated_at: '2026-10-27' })

describe('Actions loading states', () => {
  it('library', () => expectLoadingStates(Library, '/t/acme/actions'))
  it('editor', () => expectLoadingStates(Editor, '/t/acme/actions/a'))
  it('versions', () => expectLoadingStates(Versions, '/t/acme/actions/a/versions'))
  it('test panel', () => expectLoadingStates(TestPanel, '/t/acme/actions/a/test'))
  it('triggers', () => expectLoadingStates(Triggers, '/t/acme/actions/triggers/post-login'))
  it('token exchange profiles', () => expectLoadingStates(TokenExchangeProfiles, '/t/acme/actions/token-exchange-profiles'))
  it('module library', () => expectLoadingStates(ModuleLibrary, '/t/acme/actions/modules'))
  it('module editor', () => expectLoadingStates(ModuleEditor, '/t/acme/actions/modules/m'))
  it('module versions', () => expectLoadingStates(ModuleVersions, '/t/acme/actions/modules/m/versions'))

  it('library keeps its rows while the next page loads', () =>
    expectReloadKeepsRows(Library, '/t/acme/actions', (c, n) => new URL(c.url).pathname.endsWith('/triggers')
      ? { status: 200, body: { triggers: [] } }
      : { status: 200, body: { actions: [action('built')].map(a => ({ ...a, id: `a${n}`, name: `Action ${n}` })), total: 60, page: 0, per_page: 20 } }, 'Next'))

  // Review focus 4: a background build poll shows a small spinner by the
  // status and leaves the editor usable.
  it('shows a small spinner by the build status while the build is polled', async () => {
    const { wrapper } = await mountAt(Editor, '/t/acme/actions/a', () => ({ status: 200, body: action('building') }))
    expect(wrapper.find('.spinner-sm[role=status][data-background]').exists()).toBe(true)
    expect(wrapper.find('[aria-busy="true"]').exists()).toBe(false)
    expect((wrapper.get('#action-code').element as HTMLTextAreaElement).disabled).toBe(false)
    wrapper.unmount()
    document.body.innerHTML = ''
    const built = await mountAt(Editor, '/t/acme/actions/a', () => ({ status: 200, body: action('built') }))
    expect(spinners()).toEqual([])
    built.wrapper.unmount()
  })
})
