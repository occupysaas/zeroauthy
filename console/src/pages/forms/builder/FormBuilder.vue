<script setup lang="ts">
import { computed, nextTick, ref, toRaw, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ENDING, FormModel, newId, type CompRef, type PointerRef } from './model'
import { fieldsFor, variantOf, type Catalog, type Field } from './schema'
import type { Located } from './errors'
import Outline from './Outline.vue'
import Diagram from './Diagram.vue'
import Picker from './Picker.vue'
import SchemaForm from './SchemaForm.vue'
import ConditionEditor from './ConditionEditor.vue'
import Modal from '../../../ui/Modal.vue'
type Obj=Record<string,unknown>
const props=defineProps<{model:FormModel;catalog:Catalog;serverError?:(Located & {message:string})}>()
const emit=defineEmits<{change:[];select:[id:string]}>()
const {t}=useI18n(), selected=ref('$start'), revision=ref(0), deleting=ref(''), replacement=ref(ENDING), dialog=ref(false)
const doc=computed(()=>{void revision.value;return toRaw(props.model).doc()})
const nodes=computed(()=>(doc.value.nodes??[]) as Obj[])
const outline=computed(()=>{void revision.value;return toRaw(props.model).outline()})
const component=computed(()=>{
 for(let ni=0;ni<nodes.value.length;ni++) {const n=nodes.value[ni]!;const cs=((n.config as Obj)?.components??[]) as Obj[];const ci=cs.findIndex(c=>c.id===selected.value);if(ci>=0)return {stepId:String(n.id),index:ci,path:['nodes',ni,'config','components',ci] as (string|number)[],value:cs[ci]!}}
 return undefined
})
const nodeIndex=computed(()=>nodes.value.findIndex(n=>n.id===selected.value))
const node=computed(()=>nodes.value[nodeIndex.value])
const path=computed<(string|number)[]>(()=>component.value?.path ?? (node.value?['nodes',nodeIndex.value]:selected.value==='$start'?['start']:selected.value==='$ending'?['ending']:[]))
const value=computed(()=>component.value?.value ?? node.value ?? (selected.value==='$start'?doc.value.start:selected.value==='$ending'?doc.value.ending:doc.value))
const field=computed(()=>{
 const schema=component.value?variantOf(props.catalog,'FormComponent',value.value):node.value?variantOf(props.catalog,'FormNode',value.value):selected.value==='$start'?'FormStartNode':selected.value==='$ending'?'FormEndingNode':'CreateFormRequestContent'
 const f=schema?fieldsFor(props.catalog,schema):{kind:'json',path:[],label:t('forms.builder.properties'),required:false} as Field
 // Connections and structural arrays have dedicated controls; do not let a
 // JSON subtree editor silently bypass the node reference picker.
 function trim(f:Field):Field {return {...f,children:f.children?.filter(c=>!['id','coordinates','next_node','fallback','components','rules'].includes(c.path.at(-1)!) && !(selected.value==='$form'&&['nodes','start','ending','name'].includes(c.path.at(-1)!))).map(trim)}}
 return trim(f)
})
const pointers=computed(():(PointerRef & {target:string})[]=>{
 const cfg=(node.value?.config??{}) as Obj
 if(selected.value==='$start')return [{kind:'start',target:String((doc.value.start as Obj)?.next_node??ENDING)}]
 if(node.value?.type==='STEP'||node.value?.type==='FLOW')return [{kind:node.value.type==='STEP'?'step':'flow',nodeId:String(node.value.id),target:String(cfg.next_node??ENDING)}]
 if(node.value?.type==='ROUTER')return [...((cfg.rules??[]) as Obj[]).map((r,rule)=>({kind:'router-rule' as const,nodeId:String(node.value!.id),rule,target:String(r.next_node??ENDING)})),{kind:'router-fallback',nodeId:String(node.value.id),target:String(cfg.fallback??ENDING)}]
 return []
})
const rules=computed(()=>((node.value?.config as Obj)?.rules??[]) as Obj[])
function changed() {revision.value++;if(!['$start','$ending','$form'].includes(selected.value)&&!outline.value.some(n=>n.id===selected.value||n.children?.some(c=>c.id===selected.value)))select('$start');emit('change')}
function select(id:string) {selected.value=id;emit('select',id)}
function set(p:string[],v:unknown) {toRaw(props.model).set([...path.value,...p],v);changed()}
function add(kind:'STEP'|'FLOW'|'ROUTER') {select(toRaw(props.model).addNode(kind));changed()}
function addComponent(consts:Record<string,string>) {if(node.value?.type!=='STEP')return;select(toRaw(props.model).addComponent(String(node.value.id),consts));changed()}
function move(from:CompRef,to:CompRef) {toRaw(props.model).moveComponent(from,to);changed()}
function pointer(p:PointerRef,target:string) {toRaw(props.model).setPointer(p,target);changed()}
function remove() {
 if(component.value) {toRaw(props.model).remove(component.value);select(component.value.stepId);changed();return}
 if(!node.value)return
 deleting.value=String(node.value.id);replacement.value=ENDING
 if(toRaw(props.model).pointersTo(deleting.value).length)dialog.value=true
 else confirmRemove()
}
function confirmRemove() {toRaw(props.model).removeNode(deleting.value,replacement.value);dialog.value=false;select('$start');changed()}
function duplicate() {if(component.value)select(toRaw(props.model).duplicate(component.value));else if(node.value)select(toRaw(props.model).duplicate(String(node.value.id)));changed()}
function addRule() {
 const ids=new Set(outline.value.flatMap(n=>[n.id,...(n.children??[]).map(c=>c.id)]).concat(rules.value.map(r=>String(r.id))))
 toRaw(props.model).set(['nodes',nodeIndex.value,'config','rules'],[...rules.value,{id:newId(ids,'rule'),condition:'',next_node:ENDING}]);changed()
}
function ruleSet(i:number,p:string[],v:unknown) {toRaw(props.model).set(['nodes',nodeIndex.value,'config','rules',i,...p],v);changed()}
function ruleField() {const f=fieldsFor(props.catalog,'FormRouterRule');return {...f,children:f.children?.filter(c=>!['id','next_node','condition'].includes(c.path.at(-1)!))}}
function moveTo(stepId:string) {if(component.value)move(component.value,{stepId,index:((nodes.value.find(n=>n.id===stepId)?.config as Obj)?.components as unknown[]|undefined)?.length??0})}
watch(()=>props.model,()=>{selected.value='$start';revision.value++})
watch(()=>props.serverError,async e=>{if(!e)return;select(e.itemId);await nextTick();const id=['property',...e.path].join('-');(document.getElementById(id)??document.getElementById(id+'-json')??document.getElementById(id+'-operator')??document.getElementById(id+'-mode'))?.focus()})
</script>
<template>
 <section class="stack" :aria-label="t('forms.builder.builder')">
  <div class="row"><button v-for="kind in (['STEP','FLOW','ROUTER'] as const)" :key="kind" type="button" :data-add-node="kind" @click="add(kind)">{{ t('forms.builder.addNode', {kind}) }}</button><button type="button" @click="model.undo();changed()">{{ t('forms.builder.undo') }}</button><button type="button" @click="select('$form')">{{ t('forms.builder.settings') }}</button></div>
  <div class="grid gap-6 md:grid-cols-[minmax(12rem,1fr)_minmax(0,2fr)]">
   <Outline :items="outline" :selected="selected" @select="select" @move="move" />
   <section class="stack" :aria-label="t('forms.builder.properties')">
    <h2>{{ selected }}</h2>
    <p v-if="component && ['PAYMENT','GMAPS_ADDRESS','AUTH0_VERIFIABLE_CREDENTIALS','CUSTOM','FILE','SOCIAL'].includes(String(component.value.type))">{{ t('forms.builder.unavailableComponent') }}</p>
    <SchemaForm :key="selected" :catalog="catalog" :field="field" :value="value" id-prefix="property" :server-error="serverError?.itemId===selected ? serverError : undefined" @set="set" />
    <label v-for="p in pointers" :key="p.kind+String(p.rule)" class="stack">{{ t('forms.builder.pointer', {kind:p.kind}) }}
     <select :id="['property', ...(p.kind==='start'?['next_node']:p.kind==='router-rule'?['config','rules',String(p.rule),'next_node']:p.kind==='router-fallback'?['config','fallback']:['config','next_node'])].join('-')" :data-pointer="p.kind" :value="p.target" @change="pointer(p,($event.target as HTMLSelectElement).value)"><option :value="ENDING">{{ t('forms.builder.ending') }}</option><option v-for="n in nodes" :key="String(n.id)" :value="n.id">{{ n.alias || n.id }}</option></select>
    </label>
    <template v-if="node?.type==='ROUTER'">
     <button type="button" data-add-rule @click="addRule">{{ t('forms.builder.addRule') }}</button>
     <div v-for="(r,i) in rules" :key="String(r.id)" class="stack"><h3>{{ r.id }}</h3><SchemaForm :catalog="catalog" :field="ruleField()" :value="r" :id-prefix="'property-config-rules-'+i" @set="(p,v)=>ruleSet(i,p,v)" /><ConditionEditor :value="r.condition" :id-prefix="'property-config-rules-'+i+'-condition'" @set="v=>ruleSet(i,['condition'],v)" /><button type="button" @click="set(['config','rules'],rules.filter((_,j)=>j!==i))">{{ t('forms.delete') }}</button></div>
    </template>
    <div v-if="node || component" class="row"><button type="button" @click="duplicate">{{ t('forms.builder.duplicate') }}</button><button type="button" data-remove @click="remove">{{ t('forms.delete') }}</button></div>
    <label v-if="component">{{ t('forms.builder.moveTo') }}<select value="" @change="moveTo(($event.target as HTMLSelectElement).value)"><option value="" disabled>{{ t('forms.builder.chooseStep') }}</option><option v-for="n in nodes.filter(n=>n.type==='STEP'&&n.id!==component?.stepId)" :key="String(n.id)" :value="n.id">{{ n.alias || n.id }}</option></select></label>
    <Picker v-if="node?.type==='STEP'" :catalog="catalog" @pick="addComponent" />
   </section>
  </div>
  <Diagram :model="toRaw(model)" :revision="revision" @select="select" />
  <Modal v-model:open="dialog" :title="t('forms.builder.repointTitle')" :description="t('forms.builder.repointHint')"><label>{{ t('forms.builder.replacement') }}<select v-model="replacement"><option :value="ENDING">{{ t('forms.builder.ending') }}</option><option v-for="n in nodes.filter(n=>n.id!==deleting)" :key="String(n.id)" :value="n.id">{{ n.alias || n.id }}</option></select></label><button type="button" data-confirm-remove @click="confirmRemove">{{ t('forms.delete') }}</button><button type="button" @click="dialog=false">{{ t('cancel') }}</button></Modal>
 </section>
</template>
