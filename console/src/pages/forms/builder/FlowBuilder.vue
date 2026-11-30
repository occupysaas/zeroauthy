<script setup lang="ts">
import { computed, nextTick, ref, toRaw, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { FlowModel } from './model'
import { fieldsFor, variantsOf, variantOf, type Catalog, type Field } from './schema'
import type { Located } from './errors'
import { coreActions } from '../shared'
import { docURL } from '../../../links'
import SchemaForm from './SchemaForm.vue'
import ConditionEditor from './ConditionEditor.vue'
const props=defineProps<{model:FlowModel;catalog:Catalog;connections:{id:string;app_id:string;name:string}[];serverError?:(Located&{message:string})}>()
const emit=defineEmits<{change:[]}>()
const {t}=useI18n(), revision=ref(0), selected=ref(''), focus=ref(''), root=ref<HTMLElement>(), live=ref('')
const held=ref<{id:string;from:number;to:number}>()
const actions=computed(()=>{void revision.value;return toRaw(props.model).actions()})
const index=computed(()=>actions.value.findIndex(a=>a.id===selected.value))
const action=computed(()=>actions.value[index.value])
const supported=(a:Record<string,unknown>)=>(coreActions[String(a.type)]??[]).includes(String(a.action))
const groups=computed(()=>{
 const variants=variantsOf(props.catalog,'FlowAction')
 const apps=[...Object.keys(coreActions),...new Set(variants.map(v=>v.consts.type!).filter(a=>!(a in coreActions)))]
 return apps.map(app=>({app,variants:variants.filter(v=>v.consts.type===app)}))
})
const schema=computed(()=>action.value?variantOf(props.catalog,'FlowAction',action.value):undefined)
const originalField=computed(()=>schema.value?fieldsFor(props.catalog,schema.value):undefined)
const vaultPaths=computed(()=>{
 const out:string[][]=[]
 function walk(f:Field) {if(f.path.at(-1)==='connection_id')out.push(f.path);for(const c of f.children??[])walk(c)}
 if(originalField.value)walk(originalField.value)
 return out
})
const field=computed(()=>{
 function trim(f:Field):Field{return {...f,children:f.children?.filter(c=>c.path.at(-1)!=='id'&&c.path.at(-1)!=='connection_id'&&!(action.value?.action==='BOOLEAN_CONDITION'&&c.path.join('/')==='params/if')).map(trim)}}
 return originalField.value?trim(originalField.value):{kind:'json',path:[],label:t('forms.builder.properties'),required:false} as Field
})
const params=computed(()=>(action.value?.params??{}) as Record<string,unknown>)
const matchingConnections=computed(()=>props.connections.filter(c=>c.app_id===action.value?.type))
function get(p:string[]) {let v:unknown=action.value;for(const k of p)v=v&&typeof v==='object'?(v as Record<string,unknown>)[k]:undefined;return v}
function changed() {revision.value++;if(!actions.value.some(a=>a.id===selected.value))select(String(actions.value[0]?.id??''));emit('change')}
function set(p:string[],v:unknown) {if(index.value<0)return;toRaw(props.model).set(['actions',index.value,...p],v);changed()}
function select(id:string) {selected.value=id;focus.value=id}
function add(consts:Record<string,string>) {select(toRaw(props.model).add(consts));changed()}
function duplicate() {if(index.value<0)return;select(toRaw(props.model).duplicate(index.value));changed()}
function remove() {if(index.value<0)return;const i=index.value;toRaw(props.model).remove(i);changed();select(String(actions.value[Math.min(i,actions.value.length-1)]?.id??''))}
function announce(key:string) {live.value=t(`forms.builder.${key}`,{id:held.value?.id,position:(held.value?.to??0)+1,step:t('forms.flows')})}
function pickup(id:string) {const i=actions.value.findIndex(a=>a.id===id);held.value={id,from:i,to:i};announce('picked')}
async function focusItem(id:string) {select(id);await nextTick();Array.from(root.value?.querySelectorAll<HTMLElement>('[data-flow-item]')??[]).find(e=>e.dataset.flowItem===id)?.focus()}
function drop() {if(!held.value)return;const h=held.value;toRaw(props.model).move(h.from,h.to);changed();announce('dropped');held.value=undefined;select(h.id)}
function key(e:KeyboardEvent,id:string,handle=false) {
 if(handle&&[' ','Escape','ArrowUp','ArrowDown','Home','End'].includes(e.key)) {
  e.preventDefault();e.stopPropagation()
  if(e.key===' ') {if(held.value)drop();else pickup(id);return}
  if(e.key==='Escape') {announce('cancelled');held.value=undefined;return}
  if(held.value) {held.value.to=e.key==='Home'?0:e.key==='End'?actions.value.length-1:Math.max(0,Math.min(actions.value.length-1,held.value.to+(e.key==='ArrowUp'?-1:1)));announce('moved')}
  return
 }
 const i=actions.value.findIndex(a=>a.id===id)
 if(['ArrowUp','ArrowDown','Home','End'].includes(e.key)) {e.preventDefault();const at=e.key==='Home'?0:e.key==='End'?actions.value.length-1:Math.max(0,Math.min(actions.value.length-1,i+(e.key==='ArrowUp'?-1:1)));void focusItem(String(actions.value[at]!.id))}
 else if(e.key==='Enter'||e.key===' ') {e.preventDefault();select(id)}
}
function drag(e:DragEvent,id:string) {pickup(id);e.dataTransfer?.setData('text/plain',id)}
function dragDrop(i:number) {if(held.value){held.value.to=i;drop()}}
watch(()=>props.model,()=>{revision.value++;if(!actions.value.some(a=>a.id===selected.value))select(String(actions.value[0]?.id??''))},{immediate:true})
watch(()=>props.serverError,async e=>{if(!e)return;select(e.itemId);await nextTick();const id=['action-property',...e.path].join('-');(document.getElementById(id)??document.getElementById(id+'-json')??document.getElementById(id+'-operator')??document.getElementById(id+'-mode'))?.focus()})
</script>
<template>
 <section ref="root" class="stack" :aria-label="t('forms.builder.builder')">
  <button type="button" data-undo @click="toRaw(model).undo();changed()">{{ t('forms.builder.undo') }}</button>
  <div class="grid gap-6 md:grid-cols-[minmax(12rem,1fr)_minmax(0,2fr)]">
   <div><p id="flow-move-help" class="muted">{{ t('forms.builder.flowMoveHint') }}</p><ol :aria-label="t('forms.actions')" aria-describedby="flow-move-help">
    <li v-for="(a,i) in actions" :key="String(a.id)" :data-flow-item="a.id" :tabindex="focus===a.id?0:-1" :aria-current="selected===a.id?'step':undefined" @click="select(String(a.id))" @focus="focus=String(a.id)" @keydown="key($event,String(a.id))" @dragover.prevent @drop.prevent="dragDrop(i)">
     <button type="button" :data-flow-handle="a.id" :aria-label="t('forms.builder.move',{id:String(a.alias??a.id)})" :tabindex="selected===a.id?0:-1" draggable="true" @keydown="key($event,String(a.id),true)" @dragstart="drag($event,String(a.id))" @dragend="held=undefined">≡</button>
     {{ a.alias || a.id }} · {{ a.type }} {{ a.action }} <span v-if="!supported(a)">{{ t('forms.builder.vendorUnavailable') }}</span>
    </li>
   </ol><p aria-live="polite" aria-atomic="true">{{ live }}</p></div>
   <section v-if="action" class="stack" :aria-label="t('forms.builder.properties')"><h2>{{ action.alias || action.id }}</h2>
    <template v-if="supported(action)">
     <SchemaForm :key="selected" :catalog="catalog" :field="field" :value="action" id-prefix="action-property" :server-error="serverError?.itemId===selected?serverError:undefined" @set="set" />
     <label v-for="p in vaultPaths" :key="p.join('/')" :for="['action-property',...p].join('-')">{{ t('forms.vault') }}<select :id="['action-property',...p].join('-')" data-vault :value="get(p)??''" @change="set(p,($event.target as HTMLSelectElement).value||undefined)"><option value="">{{ t('forms.builder.noConnection') }}</option><option v-if="get(p)&&!matchingConnections.some(c=>c.id===get(p))" :value="String(get(p))">{{ t('forms.builder.missingConnection',{id:String(get(p))}) }}</option><option v-for="c in matchingConnections" :key="c.id" :value="c.id">{{ c.name }}</option></select></label>
     <ConditionEditor :key="selected" v-if="action.action==='BOOLEAN_CONDITION'" :value="params.if" id-prefix="action-property-params-if" @set="v=>set(['params','if'],v)" />
    </template>
    <p v-else>{{ t('forms.builder.vendorUnavailable') }}</p>
    <div class="row"><button type="button" data-duplicate-action @click="duplicate">{{ t('forms.builder.duplicate') }}</button><button type="button" data-remove-action @click="remove">{{ t('forms.delete') }}</button></div>
   </section>
  </div>
  <section :aria-label="t('forms.builder.addAction')"><h2>{{ t('forms.builder.addAction') }}</h2><a data-vendor-guide :href="docURL('forms-and-flows.md#vendor-steps')">{{ t('forms.builder.vendorGuide') }}</a>
   <div v-for="g in groups" :key="g.app"><h3>{{ g.app }}</h3><div v-for="v in g.variants" :key="v.schema"><button type="button" :data-action="g.app+':'+v.consts.action" :disabled="!supported(v.consts)" @click="add(v.consts)">{{ v.consts.action }}</button><span v-if="!supported(v.consts)"> {{ t('forms.builder.vendorUnavailable') }}</span></div></div>
  </section>
 </section>
</template>
