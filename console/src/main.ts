import { createPinia } from 'pinia'
import { createApp } from 'vue'
import { Api } from './api/client'
import App from './App.vue'
import { Auth } from './auth/auth'
import { servicesKey, type Services } from './context'
import { createConsoleI18n, savedLocale, switchLocale } from './i18n'
import { createConsoleRouter } from './router'
import { useSessionStore } from './stores/session'
import { applyTheme, savedTheme } from './theme'
import './ui/app.css'

applyTheme(savedTheme())

const origin = window.location.origin
const auth = new Auth({ origin })
const baseDomain = document.querySelector<HTMLMetaElement>('meta[name="zeroauthy-base-domain"]')?.content
const api = new Api(origin, () => auth.accessToken(), undefined, baseDomain)
const services: Services = { auth, api }

const locale = savedLocale()
const i18n = createConsoleI18n(locale)

const pinia = createPinia()
const app = createApp(App).use(pinia).use(i18n)
useSessionStore().attach(auth.user)
app.provide(servicesKey, services).use(createConsoleRouter(services))
// Mount once the saved language's catalog is in, so the first paint is in it.
void switchLocale(i18n, locale).finally(() => app.mount('#app'))
