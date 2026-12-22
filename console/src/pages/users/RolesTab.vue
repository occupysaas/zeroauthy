<script setup lang="ts">
import Spinner from '../../ui/Spinner.vue'
import LoadingRegion from '../../ui/LoadingRegion.vue'
import { onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { Role, SystemTenant, User } from '../../api/client'
import { errorMessage, useServices } from '../../context'
import Banner from '../../ui/Banner.vue'
import Button from '../../ui/Button.vue'
import Field from '../../ui/Field.vue'
import AssignmentPicker from '../roles/AssignmentPicker.vue'
import Pager from '../roles/Pager.vue'
const props = defineProps<{ tenant: SystemTenant; user: User }>(),
  { t } = useI18n(),
  { api } = useServices()
const roles = ref<Role[]>([]),
  page = ref(0),
  total = ref(0),
  loading = ref(true),
  busy = ref(false),
  error = ref(''),
  actionError = ref('')
let epoch = 0,
  seq = 0
async function load() {
  const mine = ++seq,
    current = epoch
  loading.value = true
  error.value = ''
  try {
    const result = await api.listUserRoles(props.tenant, props.user.user_id ?? '', { page: page.value, per_page: 20 })
    if (current !== epoch || mine !== seq) return
    roles.value = result.roles
    total.value = result.total
  } catch (e) {
    if (current === epoch && mine === seq) error.value = errorMessage(e)
  } finally {
    if (current === epoch && mine === seq) loading.value = false
  }
}
watch(
  () => [props.tenant.host, props.user.user_id],
  () => {
    ++epoch
    ++seq
    page.value = 0
    roles.value = []
    actionError.value = ''
    busy.value = false
    void load()
  },
  { immediate: true },
)
onBeforeUnmount(() => {
  ++epoch
  ++seq
})
function goto(next: number) {
  page.value = next
  void load()
}
async function change(method: 'POST' | 'DELETE', id: string) {
  if (!id || busy.value) return
  const current = epoch
  busy.value = true
  actionError.value = ''
  try {
    await api.changeUserRoles(props.tenant, props.user.user_id ?? '', method, [id])
    if (current !== epoch) return
    if (method === 'POST') page.value = 0
    await load()
  } catch (e) {
    if (current === epoch) actionError.value = t('sentences', { first: errorMessage(e), second: t('rbac.uncertain') })
  } finally {
    if (current === epoch) busy.value = false
  }
}
</script>
<template>
  <div class="stack">
    <p class="muted">{{ t('rbac.expiry') }}</p>
    <Banner v-if="actionError" kind="error"
      >{{ actionError }} <Button @click="load">{{ t('rbac.reload') }}</Button></Banner
    >
    <div class="card row field-row">
      <Field id="assign-role" :label="t('rbac.assignRole')" class="min-w-0 flex-1">
        <AssignmentPicker id="assign-role" kind="role" :key="JSON.stringify([tenant.host, user.user_id])"
          :tenant="tenant" :disabled="busy || loading" :assigned="roles.map(role => role.id)"
          model-value="" @update:model-value="change('POST', $event)" />
      </Field>
      <span v-if="busy" class="field-row-action flex min-h-10 items-center"><Spinner size="sm" /></span>
    </div>
    <Banner v-if="error" kind="error"
      >{{ error }} <Button @click="load">{{ t('retry') }}</Button></Banner
    >
    <LoadingRegion v-else :loading="loading" :loaded="roles.length > 0">
      <p v-if="roles.length === 0" class="card empty">{{ t('rbac.noRoles') }}</p>
      <table v-else class="data">
        <thead>
          <tr>
            <th scope="col">{{ t('rbac.name') }}</th>
            <th scope="col">{{ t('rbac.description') }}</th>
            <th scope="col">
              <span class="visually-hidden">{{ t('userd.actions') }}</span>
            </th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="role in roles" :key="role.id">
            <td>
              <RouterLink :to="{ name: 'role', params: { tenant: tenant.name, id: role.id } }">{{ role.name }}</RouterLink>
            </td>
            <td>{{ role.description }}</td>
            <td>
              <Button variant="danger" :disabled="busy" @click="change('DELETE', role.id)">{{ t('rbac.removeRole') }}</Button>
            </td>
          </tr>
        </tbody>
      </table>
      <Pager :page="page" :total="total" :busy="busy" @change="goto"
      />
    </LoadingRegion>
  </div>
</template>
