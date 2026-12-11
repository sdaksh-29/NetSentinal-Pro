import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
// Fonts are bundled locally (works offline in a college lab — no CDN).
import '@fontsource/inter/400.css';
import '@fontsource/inter/500.css';
import '@fontsource/inter/600.css';
import '@fontsource/inter/700.css';
import '@fontsource/jetbrains-mono/400.css';
import '@fontsource/jetbrains-mono/500.css';
import '@fontsource/jetbrains-mono/600.css';
import './index.css';
import App from './App.jsx';
import { bootApp } from './store/bootstrap';
import { settingsStore } from './store/settingsStore';

// Apply the cached theme before the first paint to avoid a flash.
document.documentElement.dataset.theme = settingsStore.getState().ui.theme === 'classic' ? 'classic' : 'navy';

// Start the single WebSocket connection, health polling and settings load —
// outside React so StrictMode double-mounting can never duplicate them.
bootApp();

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <BrowserRouter>
      <App />
    </BrowserRouter>
  </StrictMode>,
);
