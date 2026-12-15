<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import { TabsContent, TabsList, TabsRoot, TabsTrigger } from 'reka-ui'
import { useTenant } from '../../context'
import Banner from '../../ui/Banner.vue'
import { useTabQuery } from '../../ui/tabQuery'
import PasswordlessSettings from './PasswordlessSettings.vue'

const { t } = useI18n()
const tenant = useTenant()
const tab = useTabQuery(['email', 'sms'] as const, 'email')
</script>

<template>
  <div v-if="tenant">
    <h1>{{ t('nav.passwordless') }}</h1>
    <TabsRoot v-model="tab">
      <TabsList class="tabs flex-wrap" :aria-label="t('nav.passwordless')">
        <TabsTrigger class="tab" value="email">{{ t('mfa.factorNames.email') }}</TabsTrigger>
        <TabsTrigger class="tab" value="sms">{{ t('phone.text') }}</TabsTrigger>
      </TabsList>
      <TabsContent value="email"><PasswordlessSettings strategy="email" /></TabsContent>
      <TabsContent value="sms"><PasswordlessSettings strategy="sms" /></TabsContent>
    </TabsRoot>
  </div>
  <Banner v-else kind="error">{{ t('unknownTenant') }}</Banner>
</template>
