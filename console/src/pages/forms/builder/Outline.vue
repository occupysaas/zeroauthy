<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { CompRef, OutlineItem } from './model'
const props = defineProps<{ items: OutlineItem[]; selected: string }>()
const emit = defineEmits<{ select: [id: string]; move: [from: CompRef, to: CompRef] }>()
const { t } = useI18n()
const root = ref<HTMLElement>(), focus = ref(props.selected || '$start'), live = ref(''), closed = ref(new Set<string>())
const rows = computed(() => [
 {id:'$start',label:t('forms.builder.start'),kind:'',reachable:true},
 ...props.items.flatMap(n => [{...n}, ...(closed.value.has(n.id) ? [] : (n.children ?? []).map((c,index)=>({...c,parent:n.id,index})))]),
 {id:'$ending',label:t('forms.builder.ending'),kind:'',reachable:true},
] as (OutlineItem & {parent?:string;index?:number})[])
const steps = computed(() => props.items.filter(n=>n.kind==='STEP'))
const held = ref<{id:string;from:CompRef;to:CompRef}>()
function announce(key:string) { live.value=t(`forms.builder.${key}`,{id:held.value?.id,position:(held.value?.to.index ?? 0)+1,step:held.value?.to.stepId}) }
async function select(id:string, takeFocus=false) {
 focus.value=id; emit('select',id)
 if(takeFocus) { await nextTick(); Array.from(root.value?.querySelectorAll<HTMLElement>('[data-item]') ?? []).find(e=>e.dataset.item===id)?.focus() }
}
watch(()=>props.selected,id=>{focus.value=id})
function toggle(id:string) { const s=new Set(closed.value); if(s.has(id)) s.delete(id); else s.add(id); closed.value=s }
function pickup(id:string) {
 for(const n of props.items) { const i=n.children?.findIndex(c=>c.id===id) ?? -1; if(i>=0) {held.value={id,from:{stepId:n.id,index:i},to:{stepId:n.id,index:i}}; announce('picked'); return} }
}
function drop() { if(!held.value) return; const h=held.value; emit('move',h.from,h.to); announce('dropped'); held.value=undefined; void select(h.id,true) }
function key(e:KeyboardEvent, row:typeof rows.value[number]) {
 if(e.target instanceof HTMLButtonElement && e.target.dataset.handle && [' ','Escape','ArrowDown','ArrowUp','ArrowLeft','ArrowRight'].includes(e.key)) {
  e.preventDefault(); e.stopPropagation()
  if(e.key===' ') { if(held.value) drop(); else pickup(row.id); return }
  if(e.key==='Escape') { announce('cancelled'); held.value=undefined; return }
  const h=held.value; if(!h) return
  const si=steps.value.findIndex(s=>s.id===h.to.stepId)
  if(e.key==='ArrowLeft'||e.key==='ArrowRight') {
   const target=steps.value[si+(e.key==='ArrowLeft'?-1:1)]
   if(target) h.to={stepId:target.id,index:0}
  } else {
   const size=steps.value[si]?.children?.length ?? 0
   const max=size-(h.to.stepId===h.from.stepId?1:0)
   h.to.index=Math.max(0,Math.min(max,h.to.index+(e.key==='ArrowDown'?1:-1)))
  }
  announce('moved'); return
 }
 const i=rows.value.findIndex(r=>r.id===row.id)
 if(['ArrowDown','ArrowUp','Home','End','ArrowLeft','ArrowRight'].includes(e.key)) {
  e.preventDefault()
  if(e.key==='ArrowLeft' && row.parent) void select(row.parent,true)
  else if(e.key==='ArrowLeft' && row.children?.length && !closed.value.has(row.id)) toggle(row.id)
  else if(e.key==='ArrowRight' && row.children?.length && closed.value.has(row.id)) toggle(row.id)
  else void select(rows.value[e.key==='Home'?0:e.key==='End'?rows.value.length-1:Math.max(0,Math.min(rows.value.length-1,i+(e.key==='ArrowDown'||e.key==='ArrowRight'?1:-1)))]!.id,true)
 } else if(e.key==='Enter'||e.key===' ') {e.preventDefault(); void select(row.id)}
}
function drag(e:DragEvent,id:string) {pickup(id); e.dataTransfer?.setData('text/plain',id)}
function dragDrop(row:typeof rows.value[number]) {
 if(!held.value) return
 if(row.parent) held.value.to={stepId:row.parent,index:row.index!}
 else if(row.kind==='STEP') held.value.to={stepId:row.id,index:props.items.find(n=>n.id===row.id)?.children?.length ?? 0}
 else return
 drop()
}
function rowFor(e:Event) {const id=(e.target as Element).closest<HTMLElement>('[data-item]')?.dataset.item;return rows.value.find(r=>r.id===id)}
function click(e:MouseEvent) {const toggleId=(e.target as Element).closest<HTMLElement>('[data-toggle]')?.dataset.toggle;if(toggleId){toggle(toggleId);return}const row=rowFor(e);if(row)void select(row.id)}
function focusIn(e:FocusEvent) {const row=rowFor(e);if(row)focus.value=row.id}
function onKey(e:KeyboardEvent) {const row=rowFor(e);if(row)key(e,row)}
function onDrag(e:DragEvent) {const id=(e.target as Element).closest<HTMLElement>('[data-handle]')?.dataset.handle;if(id)drag(e,id)}
function onDrop(e:DragEvent) {const row=rowFor(e);if(row)dragDrop(row)}
</script>
<template>
 <div ref="root" @click="click" @focusin="focusIn" @keydown="onKey" @dragstart="onDrag" @dragend="held=undefined" @dragover.prevent @drop.prevent="onDrop"><p id="outline-help" class="muted">{{ t('forms.builder.moveHint') }}</p>
 <div role="tree" :aria-label="t('forms.builder.outline')" aria-describedby="outline-help">
  <div v-for="row in rows" :key="row.id" role="treeitem" :data-item="row.id" :aria-level="row.parent ? 2 : 1" :aria-expanded="row.children ? !closed.has(row.id) : undefined" :aria-selected="selected===row.id" :tabindex="focus===row.id ? 0 : -1" class="rounded px-2 py-1 cursor-pointer focus-visible:outline-2" :class="[row.parent ? 'ml-5' : '', selected===row.id ? 'bg-active' : '']">
   <button v-if="row.children?.length" type="button" tabindex="-1" :aria-label="t('forms.builder.expand', {id:row.label})" :data-toggle="row.id">{{ closed.has(row.id) ? '▸' : '▾' }}</button>
   <button v-if="row.parent && selected===row.id" type="button" :data-handle="row.id" :aria-label="t('forms.builder.move', {id:row.label})" :tabindex="selected===row.id ? 0 : -1" draggable="true">≡</button>
   {{ row.label }} {{ row.kind }} {{ !row.reachable ? t('forms.builder.unreachable') : '' }}
  </div>
 </div><p aria-live="polite" aria-atomic="true">{{ live }}</p></div>
</template>
