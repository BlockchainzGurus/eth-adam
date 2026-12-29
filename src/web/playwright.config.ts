import { defineConfig, devices } from '@playwright/test';
import process from 'node:process';

export default defineConfig({
  testDir: './test',
  testMatch: '**/*.spec.ts',
  // Un solo worker evita interferenze tra authenticator virtuali e server di sviluppo.
  workers: 1,
  reporter: 'list',
  use: {
    baseURL: 'http://localhost:4173',
    headless: true,
    trace: 'retain-on-failure',
    ...devices['Desktop Chrome']
  },
  webServer: {
    // Avvia la vera applicazione SvelteKit: le API sono interceptate nel test,
    // mentre browser, Svelte e conversione WebAuthn restano quelli di produzione.
    // Il registry finto serve al test Requester; /rpc sarà interceptato nel browser.
    command: 'PUBLIC_REGISTRY_ADDRESS=0x0000000000000000000000000000000000000001 PUBLIC_BESU_RPC_URL=/rpc npm run dev -- --host 127.0.0.1 --port 4173 --strictPort',
    url: 'http://localhost:4173',
    reuseExistingServer: !process.env.CI,
    timeout: 120_000
  }
});
