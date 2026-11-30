<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { variantsOf, type Catalog } from './schema'
import { unavailableComponents } from '../shared'
const props=defineProps<{catalog:Catalog}>()
const emit=defineEmits<{pick:[consts:Record<string,string>]}>()
const {t}=useI18n()
const groups=computed(()=>['BLOCK','FIELD','WIDGET'].map(category=>({category,items:variantsOf(props.catalog,'FormComponent').filter(v=>v.consts.category===category)})))
</script>
<template>
 <section :aria-label="t('forms.builder.addComponent')">
  <div v-for="g in groups" :key="g.category"><h3>{{ t(`forms.builder.group.${g.category}`) }}</h3>
   <div v-for="v in g.items" :key="v.schema"><button type="button" :data-pick="v.consts.type" :disabled="unavailableComponents.includes(v.consts.type!)" @click="emit('pick',v.consts)">{{ v.consts.type }}</button><span v-if="unavailableComponents.includes(v.consts.type!)"> {{ t('forms.builder.unavailableComponent') }}</span></div>
  </div>
 </section>
</template>
