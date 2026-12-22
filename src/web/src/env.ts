import { defineEnvVars } from '@sveltejs/kit/env';

export const variables = defineEnvVars({
  PUBLIC_BESU_RPC_URL: {
    public: true,
    schema: (value) => value || '/rpc',
    description: 'Endpoint JSON-RPC read-only usato dalla verifica viem nel browser.'
  },
  PUBLIC_REGISTRY_ADDRESS: {
    public: true,
    schema: (value) => value || undefined,
    description: 'Indirizzo del CertificateRegistry usato per la verifica on-chain.'
  }
});
