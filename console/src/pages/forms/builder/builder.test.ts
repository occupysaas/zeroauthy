import { afterEach, expect, it } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createI18n } from 'vue-i18n'
import { markRaw } from 'vue'
import en from '../../../locales/en'
import FormBuilder from './FormBuilder.vue'
import Outline from './Outline.vue'
import { FormModel } from './model'
import { loadCatalog, check, fieldsFor } from './schema'
import FormEdit from '../FormEdit.vue'
import { mountAt, apiError } from '../../../test/mount'
const wrappers: VueWrapper[] = []
afterEach(() => { wrappers.splice(0).forEach(w => w.unmount()); document.body.innerHTML = '' })
const plugins = () => [createI18n({ legacy: false, locale: 'en', messages: { en } })]
const empty = () => ({ start: { next_node: '$ending' }, nodes: [], ending: { resume_flow: true } })
async function builder() {
 const w = mount(FormBuilder, { props: { model: markRaw(new FormModel(empty())), catalog: await loadCatalog() }, global: { plugins: plugins() }, attachTo: document.body }); wrappers.push(w); return w
}
it('builds two steps, flow, router, components and pointers with UI controls', async () => {
 const w = await builder()
 for (const kind of ['STEP', 'STEP', 'FLOW', 'ROUTER']) await w.get(`[data-add-node=${kind}]`).trigger('click')
 await w.get('[data-item=step]').trigger('click'); await w.get('[data-pick=TEXT]').trigger('click'); await w.get('#property-label').setValue('Name')
 await w.get('[data-item=step]').trigger('click'); await w.get('[data-pointer=step]').setValue('flow')
 await w.get('[data-item=flow]').trigger('click'); await w.get('#property-config-flow_id').setValue('af_save'); await w.get('[data-pointer=flow]').setValue('router')
 await w.get('[data-item=router]').trigger('click'); await w.get('[data-add-rule]').trigger('click'); await w.get('[data-pointer=router-rule]').setValue('step_2')
 await w.get('[data-item="$start"]').trigger('click'); await w.get('[data-pointer=start]').setValue('step')
 const doc = w.props('model').doc()
 expect(doc.start).toEqual({next_node:'step'}); expect(doc.nodes).toHaveLength(4)
 expect(check(fieldsFor(await loadCatalog(), 'CreateFormRequestContent'), { name: 'Profile', ...doc })).toEqual([])
})
it('reorders by keyboard, announces moves, and cancels without changing the model', async () => {
 const m = new FormModel({nodes:[{id:'s',type:'STEP',config:{components:[{id:'a'},{id:'b'}]}}]})
 const w = mount(Outline, {props:{items:m.outline(),selected:'a'},global:{plugins:plugins()}}); wrappers.push(w)
 const h = w.get('[data-handle=a]')
 await h.trigger('keydown',{key:' '}); await h.trigger('keydown',{key:'ArrowDown'}); expect(w.get('[aria-live]').text()).toContain('2')
 await h.trigger('keydown',{key:'Escape'}); expect(w.emitted('move')).toBeUndefined()
 await h.trigger('keydown',{key:' '}); await h.trigger('keydown',{key:'ArrowDown'}); await h.trigger('keydown',{key:' '})
 expect(w.emitted('move')?.[0]).toEqual([{stepId:'s',index:0},{stepId:'s',index:1}])
})
it('repoints referenced nodes through a dialog and diagram clicks select the outline', async () => {
 const w = await builder(); await w.get('[data-add-node=STEP]').trigger('click')
 await w.get('[data-item="$start"]').trigger('click'); await w.get('[data-pointer=start]').setValue('step'); await w.get('[data-diagram=step]').trigger('click')
 expect(w.get('[data-item=step]').attributes('aria-selected')).toBe('true')
 await w.get('[data-remove]').trigger('click'); await flushPromises(); expect(document.querySelector('[role=dialog]')).not.toBeNull(); expect(w.props('model').nodes()).toHaveLength(1)
 document.querySelector<HTMLButtonElement>('[data-confirm-remove]')!.click(); await flushPromises(); expect(w.props('model').doc().start).toEqual({next_node:'$ending'})
})
it('lists unavailable components with explanations', async () => {
 const w = await builder(); await w.get('[data-add-node=STEP]').trigger('click')
 for(const type of ['PAYMENT','GMAPS_ADDRESS','AUTH0_VERIFIABLE_CREDENTIALS','CUSTOM','FILE','SOCIAL']) expect(w.get(`[data-pick=${type}]`).attributes('disabled')).toBeDefined()
 expect(w.text()).toContain('stored')
})
it('renders 20 steps × 30 components under 200 ms', () => {
 const m = new FormModel({nodes:Array.from({length:20},(_,i)=>({id:`s${i}`,type:'STEP',config:{components:Array.from({length:30},(_,j)=>({id:`c${i}_${j}`,type:'TEXT',category:'FIELD'}))}}))})
 const start=performance.now(); const w=mount(Outline,{props:{items:m.outline(),selected:'s0'},global:{plugins:plugins()}}); wrappers.push(w)
 const elapsed=performance.now()-start;expect(w.findAll('[role=treeitem]')).toHaveLength(622);expect(elapsed).toBeLessThan(200)
})
it('shares JSON edits, saves the model and focuses a server error field', async () => {
 const form={id:'ap_1',name:'Profile',...empty()}
 const {wrapper:w,calls}=await mountAt(FormEdit,'/t/acme/forms/ap_1',c=>c.method==='GET'?{status:200,body:form}:apiError(400,'invalid_body','Payload validation error at /nodes/0/config/components/0/label')); wrappers.push(w)
 await w.get('[data-add-node=STEP]').trigger('click'); await w.get('[data-pick=TEXT]').trigger('click'); await w.get('#property-label').setValue('Name')
 await w.get('[data-tab=json]').trigger('click'); expect((w.get('#form-json').element as HTMLTextAreaElement).value).toContain('Name')
 await w.get('[data-tab=builder]').trigger('click'); await w.get('[data-testid=form-form]').trigger('submit'); await flushPromises()
 expect(calls.find(c=>c.method==='PATCH')?.body).toMatchObject({nodes:[{config:{components:[{label:'Name'}]}}]}); expect(document.activeElement?.id).toBe('property-label')
})
it('preserves loaded unknown members, coordinates and unavailable components on save',async()=>{
 const body={start:{next_node:'s',future:'keep'},nodes:[{id:'s',type:'STEP',coordinates:{x:17,y:-12},future:{keep:true},config:{components:[{id:'pay',category:'FIELD',type:'PAYMENT',future:'opaque'}],next_node:'$ending'}}],ending:{resume_flow:true},future:{kept:[1,2]}}
 const {wrapper:w,calls}=await mountAt(FormEdit,'/t/acme/forms/ap_keep',()=>({status:200,body:{id:'ap_keep',name:'Keep',created_at:'x',updated_at:'x',...body}}));wrappers.push(w)
 await w.get('[data-testid=form-form]').trigger('submit');await flushPromises()
 expect(calls.find(c=>c.method==='PATCH')?.body).toMatchObject({name:'Keep',...body})
})
it('keeps undo history when switching tabs without changing JSON',async()=>{
 const {wrapper:w}=await mountAt(FormEdit,'/t/acme/forms/new',()=>({status:200,body:[]}));wrappers.push(w)
 await w.get('[data-add-node=ROUTER]').trigger('click');await w.get('[data-tab=json]').trigger('click');await w.get('[data-tab=builder]').trigger('click')
 const undo=w.findAll('button').find(b=>b.text()==='Undo')!;await undo.trigger('click');expect(w.find('[data-item=router]').exists()).toBe(false);expect(w.get('[data-item="$start"]').attributes('aria-selected')).toBe('true')
})
it('keeps malformed structural JSON editable and lets the server validate it',async()=>{
 const {wrapper:w,calls}=await mountAt(FormEdit,'/t/acme/forms/ap_bad',()=>({status:200,body:{id:'ap_bad',name:'Bad',start:{next_node:'$ending'},nodes:[]}}));wrappers.push(w)
 await w.get('[data-tab=json]').trigger('click');await w.get('#form-json').setValue('{"nodes":"invalid"}')
 await w.get('[data-testid=form-form]').trigger('submit');await flushPromises();expect(calls.find(c=>c.method==='PATCH')?.body).toMatchObject({nodes:'invalid'})
})
