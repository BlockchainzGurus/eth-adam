import { expect, test, type Page } from '@playwright/test';
import { Buffer } from 'node:buffer';

interface FinishBody {
  credential?: {
    response?: {
      attestationObject?: string;
      authenticatorData?: string;
      signature?: string;
      userHandle?: string;
    };
  };
}

const user = {
  userId: '00000000-0000-7000-8000-000000000001',
  username: 'requester',
  email: 'requester@example.org',
  role: 'REQUESTER' as const,
  aal: 'AAL1' as const,
  hasPasskey: false,
  active: true,
  createdAt: '2026-01-01T00:00:00Z'
};

const elevatedUser = { ...user, aal: 'AAL2' as const, hasPasskey: true };

function base64Url(value: string): string {
  return Buffer.from(value, 'utf8').toString('base64url');
}

async function mockIdentityApi(page: Page, onFinish: (body: FinishBody) => void): Promise<void> {
  // Le API sono mockate per isolare il test browser: la credential WebAuthn,
  // invece, viene generata davvero dal virtual authenticator del browser.
  await page.route('**/api/v1/**', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    const json = (body: unknown, status = 200) =>
      route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

    if (request.method() === 'GET' && path === '/api/v1/auth/me') {
      return json(user);
    }
    if (request.method() === 'POST' && path === '/api/v1/auth/webauthn/register/begin') {
      return json({
        ceremonyId: 'ceremony-test',
        options: {
          publicKey: {
            rp: { id: 'localhost', name: 'eth-adam' },
            user: {
              id: base64Url(user.userId),
              name: user.username,
              displayName: user.username
            },
            challenge: Buffer.alloc(32, 7).toString('base64url'),
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
            timeout: 60_000,
            authenticatorSelection: {
              residentKey: 'preferred',
              userVerification: 'required'
            },
            attestation: 'none'
          }
        }
      });
    }
    if (request.method() === 'POST' && path === '/api/v1/auth/webauthn/register/finish') {
      onFinish(request.postDataJSON() as FinishBody);
      return json(elevatedUser);
    }
    return json({ error: 'Not found', code: 'NOT_FOUND' }, 404);
  });
}

test('registra una Passkey con Virtual Authenticator WebAuthn', async ({ page }) => {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');

  // CTAP2 con UV e resident key: simula un passkey hardware senza dispositivo fisico.
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true
    }
  });

  let finishBody: FinishBody | undefined;
  await mockIdentityApi(page, (body) => {
    finishBody = body;
  });

  try {
    await page.goto('/');
    const registerButton = page.getByRole('button', { name: 'Registra Passkey' });
    await expect(registerButton).toBeVisible();
    await registerButton.click();

    // Il componente deve aggiornare AAL2 solo dopo finish e mostrare la passkey registrata.
    await expect(page.getByText('AAL2', { exact: true })).toBeVisible();
    await expect(page.getByText('Passkey: registrata')).toBeVisible();
    expect(finishBody?.credential?.response?.attestationObject).toBeTruthy();
  } finally {
    await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
    await cdp.detach();
  }
});

test('accede con Passkey dopo il reload con Virtual Authenticator', async ({ page }) => {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true
    }
  });

  try {
    // Prima creo una credential residente con il flusso di registration;
    // il virtual authenticator la conserva per la successiva assertion.
    await mockIdentityApi(page, () => undefined);
    await page.goto('/');
    await page.getByRole('button', { name: 'Registra Passkey' }).click();
    await expect(page.getByText('Passkey: registrata')).toBeVisible();

    await page.unroute('**/api/v1/**');
    let loginFinishBody: FinishBody | undefined;
    await page.route('**/api/v1/**', async (route) => {
      const request = route.request();
      const path = new URL(request.url()).pathname;
      const json = (body: unknown, status = 200) =>
        route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

      if (request.method() === 'GET' && path === '/api/v1/auth/me') {
        return json({ error: 'Unauthorized', code: 'UNAUTHORIZED' }, 401);
      }
      if (request.method() === 'POST' && path === '/api/v1/auth/webauthn/login/begin') {
        return json({
          ceremonyId: 'login-ceremony-test',
          options: {
            publicKey: {
              challenge: Buffer.alloc(32, 9).toString('base64url'),
              rpId: 'localhost',
              allowCredentials: [],
              timeout: 60_000,
              userVerification: 'required'
            }
          }
        });
      }
      if (request.method() === 'POST' && path === '/api/v1/auth/webauthn/login/finish') {
        loginFinishBody = request.postDataJSON() as FinishBody;
        return json(elevatedUser);
      }
      return json({ error: 'Not found', code: 'NOT_FOUND' }, 404);
    });

    await page.reload();
    await page.getByRole('button', { name: 'Accedi con Passkey' }).click();
    await expect(page.getByText('AAL2', { exact: true })).toBeVisible();
    expect(loginFinishBody?.credential?.response?.authenticatorData).toBeTruthy();
    expect(loginFinishBody?.credential?.response?.signature).toBeTruthy();
  } finally {
    await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
    await cdp.detach();
  }
});
