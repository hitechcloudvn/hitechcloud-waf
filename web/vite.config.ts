import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

const api = process.env.WAF_API ?? 'http://localhost:8080'

export default defineConfig({
  plugins: [react()],
  // CSP của control plane không cho phép tài nguyên dạng data: ngoài ảnh.
  build: { assetsInlineLimit: 0 },
  server: { proxy: { '/api': api, '/docs': api } },
})
