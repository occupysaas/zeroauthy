// The Actions section tab that owns a route: pages inside one Action belong to
// the Library, module pages to Modules, an execution to Execution lookup.
export type ActionsTab = 'library' | 'triggers' | 'execution' | 'tep' | 'modules'

export function activeTab(name: string): ActionsTab {
  if (name === 'action-execution' || name === 'execution-view') return 'execution'
  if (name.startsWith('action-module')) return 'modules'
  if (name === 'token-exchange-profiles') return 'tep'
  if (name === 'action-triggers') return 'triggers'
  return 'library'
}
