import { afterEach, expect, it } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createI18n } from 'vue-i18n'
import { markRaw } from 'vue'
import en from '../../../locales/en'
import FlowBuilder from './FlowBuilder.vue'
import ConditionEditor from './ConditionEditor.vue'
import FlowEdit from '../FlowEdit.vue'
import { FlowModel } from './model'
import { check, fieldsFor, loadCatalog, variantOf } from './schema'
import { docURL } from '../../../links'
import { mountAt, apiError } from '../../../test/mount'
const wrappers:VueWrapper[]=[]
afterEach(()=>{wrappers.splice(0).forEach(w=>w.unmount());document.body.innerHTML=''})
const plugins=()=>[createI18n({legacy:false,locale:'en',messages:{en}})]
const vault=[{id:'ac_http',app_id:'HTTP',name:'HTTP credentials'},{id:'ac_jwt',app_id:'JWT',name:'Signing'}]
async function builder(actions:Record<string,unknown>[]=[]){const w=mount(FlowBuilder,{props:{model:markRaw(new FlowModel({actions})),catalog:await loadCatalog(),connections:vault},global:{plugins:plugins()},attachTo:document.body});wrappers.push(w);return w}
it('adds HTTP with a matching vault, builds an AND of two rules, reorders and duplicates',async()=>{
 const w=await builder()
 await w.get('[data-action="HTTP:SEND_REQUEST"]').trigger('click')
 await w.get('#action-property-params-url').setValue('https://example.test/hook')
 expect(w.get('[data-vault]').text()).toContain('HTTP credentials');expect(w.get('[data-vault]').text()).not.toContain('Signing')
 await w.get('[data-vault]').setValue('ac_http')
 await w.get('[data-action="FLOW:BOOLEAN_CONDITION"]').trigger('click')
 await w.get('#action-property-params-if-mode').setValue('rules')
 await w.get('#action-property-params-if-operator').setValue('AND')
 await w.get('[data-add-condition]').trigger('click')
 await w.get('#action-property-params-if-operands-0-operator').setValue('EXISTS');await w.get('#action-property-params-if-operands-0-operand-0').setValue('{{fields.name}}')
 await w.get('#action-property-params-if-operands-1-operator').setValue('IS_TRUE');await w.get('#action-property-params-if-operands-1-operand-0').setValue('{{fields.consent}}')
 const handle=w.get('[data-flow-handle=boolean_condition]')
 await handle.trigger('keydown',{key:' '});await handle.trigger('keydown',{key:'ArrowUp'});await handle.trigger('keydown',{key:' '})
 expect(w.get('[aria-live]').text()).toContain('1')
 await w.get('[data-duplicate-action]').trigger('click')
 const actions=w.props('model').actions();expect(actions).toHaveLength(3);expect(new Set(actions.map(a=>a.id)).size).toBe(3)
 expect(actions[0]).toMatchObject({params:{if:{operator:'AND',operands:[{operator:'EXISTS',operands:['{{fields.name}}']},{operator:'IS_TRUE',operands:['{{fields.consent}}']}]}}})
 expect(actions[2]).toMatchObject({type:'HTTP',params:{connection_id:'ac_http',url:'https://example.test/hook'}})
 for(const a of actions)expect(check(fieldsFor(await loadCatalog(),variantOf(await loadCatalog(),'FlowAction',a)!),a)).toEqual([])
})
it('keeps vendor and unknown fields untouched and links the vendor guide',async()=>{
 const action={id:'vendor',type:'SLACK',action:'POST_MESSAGE',params:{connection_id:'ac_legacy',text:'hello'},future:{kept:true}}
 const w=await builder([action]);expect(w.props('model').actions()).toEqual([action]);expect(w.text()).toContain('not available')
 expect(w.get('[data-vendor-guide]').attributes('href')).toBe(docURL('forms-and-flows.md#vendor-steps'))
 expect(w.get('[data-action="SLACK:POST_MESSAGE"]').attributes('disabled')).toBeDefined()
 await w.get('[data-flow-item=vendor]').trigger('click');expect(w.props('model').actions()).toEqual([action])
})
it('cancels a keyboard move without changing actions and supports undo',async()=>{
 const w=await builder([{id:'a',type:'FLOW',action:'DO_NOTHING',params:{}},{id:'b',type:'FLOW',action:'DO_NOTHING',params:{}}])
 const h=w.get('[data-flow-handle=a]');await h.trigger('keydown',{key:' '});await h.trigger('keydown',{key:'ArrowDown'});await h.trigger('keydown',{key:'Escape'})
 expect(w.props('model').actions().map(a=>a.id)).toEqual(['a','b'])
 await w.get('[data-flow-item=a]').trigger('click');await w.get('[data-remove-action]').trigger('click');await w.get('[data-undo]').trigger('click');expect(w.props('model').actions().map(a=>a.id)).toEqual(['a','b'])
})
it('preserves arbitrary conditions until explicitly changed',async()=>{
 const value={future:'opaque',operands:[true]};const w=mount(ConditionEditor,{props:{value,idPrefix:'c'},global:{plugins:plugins()}});wrappers.push(w)
 expect(w.emitted('set')).toBeUndefined();expect(w.get('textarea').element.value).toContain('opaque')
})
it('shares tabs, loads tenant vaults, saves actions, and focuses server validation errors',async()=>{
 let reject=false
 const actions=[{id:'req',type:'HTTP',action:'SEND_REQUEST',params:{url:'https://example.test'}}]
 const flow={id:'af_1',name:'Hook',actions}
 const {wrapper:w,calls}=await mountAt(FlowEdit,'/t/acme/flows/af_1',c=>{
  if(c.url.includes('/vault/connections'))return {status:200,body:vault}
  if(c.url.includes('/executions'))return {status:200,body:{executions:[]}}
  if(c.method==='PATCH'&&reject)return apiError(400,'invalid_body','Payload validation error at /actions/0/params/url')
  return {status:200,body:c.method==='PATCH'?{...flow,...c.body as object}:flow}
 });wrappers.push(w)
 await w.get('[data-flow-item=req]').trigger('click');await w.get('[data-vault]').setValue('ac_http')
 await w.get('[data-tab=json]').trigger('click');expect((w.get('#flow-json').element as HTMLTextAreaElement).value).toContain('ac_http')
 await w.get('[data-tab=builder]').trigger('click');await w.get('[data-testid=flow-form]').trigger('submit');await flushPromises()
 expect(calls.find(c=>c.method==='PATCH')?.body).toEqual({name:'Hook',actions:[{...actions[0],params:{url:'https://example.test',connection_id:'ac_http'}}]})
 reject=true;await w.get('[data-testid=flow-form]').trigger('submit');await flushPromises();expect(document.activeElement?.id).toBe('action-property-params-url')
})
it('switches AND to OR without losing rules and can edit a known condition as JSON',async()=>{
 const value={operator:'AND',operands:[{operator:'EXISTS',operands:['{{fields.name}}']},{operator:'IS_TRUE',operands:[true]}],future:'kept'}
 const w=mount(ConditionEditor,{props:{value,idPrefix:'rules'},global:{plugins:plugins()}});wrappers.push(w)
 await w.get('#rules-operator').setValue('OR')
 expect(w.emitted('set')?.at(-1)).toEqual([{...value,operator:'OR'}])
 await w.get('#rules-mode').setValue('json');expect(w.find('textarea').exists()).toBe(true)
})

it('restores a keyboard focus target after undo removes the selected action',async()=>{
 const w=await builder([{id:'a',type:'FLOW',action:'DO_NOTHING',params:{}}]);await w.get('[data-action="HTTP:SEND_REQUEST"]').trigger('click');await w.get('[data-undo]').trigger('click')
 expect(w.get('[data-flow-item=a]').attributes('tabindex')).toBe('0')
})
