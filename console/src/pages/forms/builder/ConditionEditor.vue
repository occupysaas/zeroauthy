<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
const props=defineProps<{value:unknown;idPrefix:string;depth?:number}>()
const emit=defineEmits<{set:[value:unknown]}>()
const {t}=useI18n()
const unary=['EXISTS','NOT_EXISTS','IS_NULL','IS_NOT_NULL','HAS_NOT_VALUE','IS_TRUE','IS_FALSE']
const binary=['GREATER_THAN','GREATER_OR_EQUAL','LESS_THAN','LESS_OR_EQUAL','EQUAL','NOT_EQUAL','INCLUDES','NOT_INCLUDES','STARTS_WITH','ENDS_WITH']
const ops=['AND','OR',...binary,...unary]
const rule=computed(()=>props.value && typeof props.value==='object'&&!Array.isArray(props.value)?props.value as Record<string,unknown>:undefined)
const jsonMode=ref(false)
const mode=computed(()=>jsonMode.value?'json':typeof props.value==='string'||props.value===undefined?'expression':typeof props.value==='boolean'?'boolean':rule.value&&ops.includes(String(rule.value.operator))&&Array.isArray(rule.value.operands)&&(props.depth??0)<16?'rules':'json')
const operands=computed(()=>Array.isArray(rule.value?.operands)?rule.value.operands:[])
const group=computed(()=>['AND','OR'].includes(String(rule.value?.operator)))
const raw=ref(''),error=ref('')
watch(()=>props.value,v=>{raw.value=JSON.stringify(v??null,null,2)}, {immediate:true})
function choose(mode:string) {jsonMode.value=mode==='json';if(jsonMode.value)return;emit('set',mode==='expression'?'':mode==='boolean'?true:mode==='rules'?{operator:'AND',operands:[{operator:'EQUAL',operands:['','']}]}:props.value)}
function operator(op:string) {
 if(op===rule.value?.operator)return
 const list=op==='AND'||op==='OR' ? (group.value?operands.value:[props.value??{operator:'EQUAL',operands:['','']}]) : Array.from({length:unary.includes(op)?1:2},(_,i)=>group.value?'':operands.value[i]??'')
 emit('set',{...rule.value,operator:op,operands:list})
}
function operand(i:number,v:unknown) {const list=[...operands.value];list[i]=v;emit('set',{...rule.value,operands:list})}
function valueText(v:unknown) {return typeof v==='string'?v:JSON.stringify(v)}
function input(v:string) {try{return JSON.parse(v)}catch{return v}}
function json() {try{const v=JSON.parse(raw.value);error.value='';emit('set',v)}catch{error.value=t('forms.builder.jsonInvalid')}}
</script>
<template>
 <fieldset class="stack"><legend>{{ t('forms.builder.condition') }}</legend>
  <label :for="idPrefix+'-mode'">{{ t('forms.builder.conditionMode') }}</label>
  <select :id="idPrefix+'-mode'" :value="mode" @change="choose(($event.target as HTMLSelectElement).value)"><option value="expression">{{ t('forms.builder.expression') }}</option><option value="rules">{{ t('forms.builder.rules') }}</option><option value="boolean">{{ t('forms.builder.boolean') }}</option><option value="json">{{ t('forms.builder.json') }}</option></select>
  <template v-if="mode==='expression'"><label :for="idPrefix">{{ t('forms.builder.expression') }}</label><input :id="idPrefix" :value="value??''" @input="emit('set',($event.target as HTMLInputElement).value)"></template>
  <template v-else-if="mode==='boolean'"><label :for="idPrefix">{{ t('forms.builder.boolean') }}</label><select :id="idPrefix" :value="String(value)" @change="emit('set',($event.target as HTMLSelectElement).value==='true')"><option value="true">{{ t('forms.yes') }}</option><option value="false">{{ t('forms.no') }}</option></select></template>
  <template v-else-if="mode==='rules'">
   <label :for="idPrefix+'-operator'">{{ t('forms.builder.operator') }}</label><select :id="idPrefix+'-operator'" :value="rule?.operator" @change="operator(($event.target as HTMLSelectElement).value)"><option v-for="op in ops" :key="op" :value="op">{{ op }}</option></select>
   <template v-if="group"><div v-for="(v,i) in operands" :key="i" class="stack"><ConditionEditor :value="v" :id-prefix="idPrefix+'-operands-'+i" :depth="(depth??0)+1" @set="v=>operand(i,v)" /><button type="button" :disabled="operands.length===1" @click="emit('set',{...rule,operands:operands.filter((_,j)=>j!==i)})">{{ t('forms.builder.removeRule') }}</button></div><button type="button" data-add-condition @click="emit('set',{...rule,operands:[...operands,{operator:'EQUAL',operands:['','']}]})">{{ t('forms.builder.addRule') }}</button></template>
   <template v-else><p class="muted">{{ t('forms.builder.operandHint') }}</p><label v-for="(v,i) in operands" :key="i" :for="idPrefix+'-operand-'+i">{{ t('forms.builder.operand',{n:i+1}) }}<input :id="idPrefix+'-operand-'+i" :value="valueText(v)" @input="operand(i,input(($event.target as HTMLInputElement).value))"></label></template>
  </template>
  <template v-else><label :for="idPrefix+'-json'">{{ t('forms.builder.json') }}</label><textarea :id="idPrefix+'-json'" v-model="raw" rows="6" @change="json" /><p v-if="error" role="alert">{{ error }}</p></template>
 </fieldset>
</template>
