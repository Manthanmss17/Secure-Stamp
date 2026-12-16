import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  define: {
    __ENABLE_DESKTOP_OPERATOR__: JSON.stringify(process.env.VITE_TARGET === 'desktop'),
  },
})
