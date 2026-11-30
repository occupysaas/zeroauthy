<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import type { FormModel } from './model'
const props=defineProps<{model:FormModel;revision:number}>()
const emit=defineEmits<{select:[id:string]}>()
const {t}=useI18n()
const positions=computed(()=>{ void props.revision; return props.model.layout() })
const boxes=computed(()=>[{id:'$start',label:t('forms.builder.start'),x:0,y:0},...props.model.nodes().map(n=>({id:n.id,label:n.alias??n.id,...positions.value.get(n.id)!})),{id:'$ending',label:t('forms.builder.ending'),x:Math.max(0,...Array.from(positions.value.values(),p=>p.x))+300,y:0}])
const bounds=computed(()=>{const xs=boxes.value.map(b=>b.x),ys=boxes.value.map(b=>b.y);const minX=Math.min(0,...xs)-20,minY=Math.min(0,...ys)-20;return `${minX} ${minY} ${Math.max(...xs)-minX+240} ${Math.max(...ys)-minY+100}`})
const lines=computed(()=>{ void props.revision; return props.model.allPointers().flatMap(p=>{const a=boxes.value.find(b=>b.id===(p.nodeId??'$start')),b=boxes.value.find(b=>b.id===p.target);return a&&b?[{a,b}]:[]}) })
</script>
<template>
 <svg :viewBox="bounds" role="group" :aria-label="t('forms.builder.diagram')" class="w-full max-h-112">
  <title>{{ t('forms.builder.diagram') }}</title>
  <line v-for="(l,i) in lines" :key="i" :x1="l.a.x+200" :y1="l.a.y+30" :x2="l.b.x" :y2="l.b.y+30" stroke="currentColor" />
  <g v-for="b in boxes" :key="b.id" :transform="`translate(${b.x},${b.y})`" role="button" class="cursor-pointer focus:stroke-4" tabindex="0" :data-diagram="b.id" :aria-label="t('forms.builder.select', {id:b.label})" @click="emit('select',b.id)" @keydown.enter.prevent="emit('select',b.id)" @keydown.space.prevent="emit('select',b.id)"><rect width="200" height="60" rx="6" fill="var(--bg, white)" stroke="currentColor" /><text x="10" y="35" fill="currentColor">{{ b.label }}</text></g>
 </svg>
</template>
