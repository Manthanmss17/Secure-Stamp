import { StrictMode, Suspense } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.jsx'

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <Suspense fallback={<div style={{ padding: 24, fontFamily: 'sans-serif' }}>Loading SecureStamp...</div>}>
      <App />
    </Suspense>
  </StrictMode>,
)
