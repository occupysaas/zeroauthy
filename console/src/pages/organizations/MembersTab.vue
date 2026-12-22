<script setup lang="ts">
import LoadingRegion from '../../ui/LoadingRegion.vue'
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { OrganizationMember, SystemTenant } from '../../api/client'
import { useServices } from '../../context'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import AssignmentPicker from '../roles/AssignmentPicker.vue'
import Field from '../../ui/Field.vue'
import Pager from '../roles/Pager.vue'
import MemberRoles from './MemberRoles.vue'
import { usePanel } from './context'
const props = defineProps<{ tenant: SystemTenant; organizationId: string }>(), { t } = useI18n(), { api } = useServices()
const members = ref<OrganizationMember[]>([]), userId = ref(''), page = ref(0), total = ref(0), selected = ref('')
const { loaded, loading, error, busy, reloadRequired, load, change } = usePanel(
  () => [props.tenant.host, props.organizationId],
  () => api.listOrganizationMembers(props.tenant, props.organizationId, page.value),
  r => { members.value = r.members; total.value = r.total },
  () => { members.value = []; page.value = 0; userId.value = ''; selected.value = '' },
)
function goto(next: number) { page.value = next; void load() }
function membership(method: 'POST' | 'DELETE', id: string) {
  if (!id) return
  void change(() => api.changeOrganizationMembers(props.tenant, props.organizationId, method, [id]), async () => {
    if (method === 'DELETE' && selected.value === id) selected.value = ''
    if (method === 'POST') { userId.value = ''; page.value = 0 }
    await load()
  })
}
</script>
<template>
  <div class="stack"><p>{{ t('orgs.membershipHint') }}</p>
    <Banner v-if="error" kind="error">{{ error }} <Button :disabled="busy" @click="load">{{ t('retry') }}</Button></Banner><Banner v-if="reloadRequired" kind="error">{{ t('orgs.uncertain') }}</Banner>
    <form class="card flex flex-wrap items-end gap-2" @submit.prevent="membership('POST', userId)">
      <Field id="organization-user-search" :label="t('users.search')" class="min-w-0 flex-[1_1_16rem]">
        <AssignmentPicker id="organization-user-search" kind="user" :key="JSON.stringify([tenant.host, organizationId])"
          :tenant="tenant" :disabled="busy || loading || reloadRequired" v-model="userId" :assigned="members.map(m => m.user_id)" />
      </Field>
      <Button type="submit" :disabled="busy || loading || reloadRequired || !userId">{{ t('orgs.addMember') }}</Button>
    </form>
    <LoadingRegion :loading="loading" :loaded="loaded"><p v-if="!members.length">{{ t('orgs.noMembers') }}</p>
      <div v-for="member in members" :key="member.user_id" class="card row"><RouterLink :to="{ name: 'user', params: { tenant: tenant.name, id: member.user_id } }">{{ member.name || member.email || member.user_id }}</RouterLink><code>{{ member.user_id }}</code><Button :disabled="busy" @click="selected = member.user_id!">{{ t('orgs.memberRoles') }}</Button><Button variant="danger" :disabled="busy || reloadRequired" @click="membership('DELETE', member.user_id!)">{{ t('orgs.removeMember') }}</Button></div>
      <Pager :page="page" :total="total" :busy="busy" @change="goto" />
    </LoadingRegion>
    <section v-if="selected" class="card stack"><h2>{{ t('orgs.memberRoles') }}: {{ selected }}</h2><Button @click="selected = ''">{{ t('close') }}</Button><MemberRoles :tenant="tenant" :organization-id="organizationId" :user-id="selected" /></section>
  </div>
</template>
