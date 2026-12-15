<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import { useTenant } from '../../context'
import Banner from '../../ui/Banner.vue'
import Provider from './Provider.vue'

const { t } = useI18n()
const tenant = useTenant()
</script>

<template>
  <Provider v-if="tenant" :key="tenant.name + ':email-provider'" />
  <Banner v-else kind="error">{{ t('unknownTenant') }}</Banner>
</template>
