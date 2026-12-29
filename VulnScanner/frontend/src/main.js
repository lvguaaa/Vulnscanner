import { createApp } from 'vue'
import ElementPlus from 'element-plus'
import 'element-plus/dist/index.css'
import * as ElementPlusIconsVue from '@element-plus/icons-vue'
// 中文语言包：Element Plus 内置组件的文案（MessageBox 按钮、分页器、日期选择器等）
// 必须显式引入，否则组件会显示 i18n 的 key（如 el.messagebox.confirm）
import zhCn from 'element-plus/es/locale/lang/zh-cn'
import App from './App.vue'
import router from './router'

const app = createApp(App)

// 注册所有 Element Plus 图标
for (const [key, component] of Object.entries(ElementPlusIconsVue)) {
  app.component(key, component)
}

// 注意：必须传入完整的语言包对象。
// 之前写的是 { locale: { el: {} } } —— 一个空的 el 对象，
// Element Plus 的 translate() 用 lodash.get(locale, path, path) 取值，
// 查不到时会把 key 本身作为兜底返回，于是按钮显示成 "el.messagebox.confirm"。
app.use(ElementPlus, { locale: zhCn })
app.use(router)
app.mount('#app')
