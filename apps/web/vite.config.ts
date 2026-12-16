import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  server: {
    proxy: {
      '^/v1/wallets/ws(/mpc)?$': { target: 'ws://127.0.0.1:8080', ws: true },
    },
  },
  worker: { format: 'es' },
  plugins: [react(), tailwindcss()],
})
