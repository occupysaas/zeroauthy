<script setup lang="ts">
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { TabsContent, TabsList, TabsRoot, TabsTrigger } from 'reka-ui'
import { useTenant } from '../../context'
import Banner from '../../ui/Banner.vue'
import Templates from './Templates.vue'
import Preview from './Preview.vue'

const { t } = useI18n()
const tenant = useTenant()
const tab = ref('templates')
</script>

<template>
  <div v-if="tenant">
    <h1>{{ t('nav.emails') }}</h1>
    <TabsRoot v-model="tab">
      <TabsList class="tabs flex-wrap" :aria-label="t('nav.emails')">
        <TabsTrigger class="tab" value="templates">{{ t('emails.templatesTab') }}</TabsTrigger>
        <TabsTrigger class="tab" value="preview">{{ t('emails.previewTab') }}</TabsTrigger>
      </TabsList>
      <TabsContent value="templates"><Templates :key="tenant.name + ':email-templates'" /></TabsContent>
      <TabsContent value="preview"><Preview :key="tenant.name + ':email-preview'" /></TabsContent>
    </TabsRoot>
  </div>
  <Banner v-else kind="error">{{ t('unknownTenant') }}</Banner>
</template>
