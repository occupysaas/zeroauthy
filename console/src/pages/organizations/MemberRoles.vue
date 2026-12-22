<script setup lang="ts">
import LoadingRegion from '../../ui/LoadingRegion.vue'
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { Role, SystemTenant } from '../../api/client'
import { useServices } from '../../context'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import AssignmentPicker from '../roles/AssignmentPicker.vue'
import Field from '../../ui/Field.vue'
import Pager from '../roles/Pager.vue'
import { usePanel } from './context'
const props = defineProps<{ tenant: SystemTenant; organizationId: string; userId: string }>(), { t } = useI18n(), { api } = useServices()
const roles = ref<Role[]>([]), page = ref(0), total = ref(0), roleId = ref('')
const { loaded, loading, error, busy, reloadRequired, load, change } = usePanel(() => [props.tenant.host, props.organizationId, props.userId], () => api.listOrganizationMemberRoles(props.tenant, props.organizationId, props.userId, page.value), r => { roles.value = r.roles; total.value = r.total }, () => { roles.value = []; page.value = 0; roleId.value = '' })
function goto(next: number) { page.value = next; void load() }
function assign(method: 'POST' | 'DELETE', id = roleId.value) {
  if (!id || (method === 'POST' && total.value >= 50)) return
  void change(() => api.changeOrganizationMemberRoles(props.tenant, props.organizationId, props.userId, method, [id]), async () => { roleId.value = ''; await load() })
}
</script>
<template>
  <div class="stack"><p>{{ t('orgs.roleLimit') }}</p><Banner v-if="error" kind="error">{{ error }} <Button :disabled="busy" @click="load">{{ t('retry') }}</Button></Banner><Banner v-if="reloadRequired" kind="error">{{ t('orgs.uncertain') }}</Banner>
    <form class="row field-row" @submit.prevent="assign('POST')"><Field id="organization-role-id" :label="t('rbac.name')" class="min-w-0 flex-[1_1_16rem]">
        <AssignmentPicker id="organization-role-id" kind="role" :key="JSON.stringify([tenant.host, organizationId, userId])" :tenant="tenant"
          :disabled="busy || loading || reloadRequired || total >= 50" v-model="roleId" :assigned="roles.map(r => r.id)" />
      </Field><Button type="submit" :disabled="busy || reloadRequired || !roleId || total >= 50">{{ t('orgs.assignRole') }}</Button></form>
    <LoadingRegion :loading="loading" :loaded="loaded"><p v-if="!roles.length">{{ t('orgs.noRoles') }}</p><div v-for="role in roles" :key="role.id" class="row"><span>{{ role.name }}</span><code>{{ role.id }}</code><Button variant="danger" :disabled="busy || reloadRequired" @click="assign('DELETE', role.id)">{{ t('orgs.removeRole') }}</Button></div><Pager :page="page" :total="total" :busy="busy" @change="goto" /></LoadingRegion>
  </div>
</template>
