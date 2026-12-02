import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Dev server proxies the API to the Flask backend on :5001.
export default defineConfig({
  plugins: [react()],
  server: { port: 5174, proxy: { '/api': 'http://127.0.0.1:5001' } },
  build: { outDir: 'dist', emptyOutDir: true, sourcemap: false },
})
