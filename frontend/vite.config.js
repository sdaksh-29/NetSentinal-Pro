import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

// https://vite.dev/config/
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  // Where the dev/preview server proxies API + WebSocket traffic.
  // Override with e.g. `VITE_BACKEND_URL=http://127.0.0.1:9000 npm run dev`.
  const backend = (env.VITE_BACKEND_URL || 'http://127.0.0.1:8000').replace(/\/+$/, '');
  const wsBackend = backend.replace(/^http/i, 'ws');

  const proxy = {
    '/api': { target: backend },
    '/health': { target: backend },
    '/inject': { target: backend },
    '/ws': { target: wsBackend, ws: true },
  };

  return {
    plugins: [react(), tailwindcss()],
    server: {
      host: '127.0.0.1', // localhost only — never expose the dashboard on the LAN
      port: 5173,
      strictPort: true,
      proxy,
    },
    preview: {
      host: '127.0.0.1',
      port: 4173,
      strictPort: true,
      proxy,
    },
    build: {
      chunkSizeWarningLimit: 1200,
      rolldownOptions: {
        output: {
          codeSplitting: {
            // Groups capture their dependencies too, so the React core group must win first.
            groups: [
              { name: 'vendor', test: /node_modules[\\/](react|react-dom|react-router|react-router-dom|scheduler|lucide-react|use-sync-external-store)[\\/]/, priority: 30 },
              { name: 'charts', test: /node_modules[\\/](recharts|d3-|victory-vendor|decimal\.js-light|es-toolkit|immer|reselect|@reduxjs|redux|react-redux)/, priority: 20 },
              { name: 'three', test: /node_modules[\\/](three|three-stdlib|three-mesh-bvh|@react-three|troika-|camera-controls|maath|meshline|stats-gl|detect-gpu|react-reconciler|its-fine|zustand|suspend-react)/, priority: 10 },
            ],
          },
        },
      },
    },
    test: {
      environment: 'node',
      include: ['src/**/*.test.{js,jsx}'],
    },
  };
});
