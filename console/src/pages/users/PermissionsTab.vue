<script setup lang="ts">
import type { SystemTenant, User } from '../../api/client'
import PermissionAssignments from '../roles/PermissionAssignments.vue'
import EffectivePermissions from './EffectivePermissions.vue'
defineProps<{ tenant: SystemTenant; user: User }>()
</script>
<template>
  <div class="stack">
    <PermissionAssignments :tenant="tenant" kind="users" :id="user.user_id ?? ''" />
    <EffectivePermissions :tenant="tenant" :user-id="user.user_id ?? ''" />
  </div>
</template>
