# Documentazione Database & Hardening MongoDB 9.0 — `eth-adam`

Specifica degli schemi BSON, delle regole `$jsonSchema`, degli indici e dei ruoli *least-privilege* delle due istanze **MongoDB 9.0** fisicamente separate (`identity-db` e `certificate-db`).

- Script di inizializzazione: [init-identity.js](../../deploy/mongo/init-identity.js), [init-cert.js](../../deploy/mongo/init-cert.js)
- Configurazioni demone: [identity-mongod.conf](../../deploy/mongo/identity-mongod.conf), [cert-mongod.conf](../../deploy/mongo/cert-mongod.conf)
- Helper sanitizzazione Go (`CWE-943`): [sanitize.go](../../src/services/pkg/mongoutil/sanitize.go)

---

## 1. Segregazione Fisica & Hardening Comuni

Le due istanze non condividono rete Docker, volumi, chiavi TLS né credenziali:

| Parametro | `identity-db` (`eth_adam_identity`) | `certificate-db` (`eth_adam_certs`) |
| :--- | :--- | :--- |
| **Rete Docker isolata** | `auth-net` (`internal: true`) | `cert-net` (`internal: true`) |
| **Microservizi ammessi** | Solo `auth` | Solo `oracle` (`verifier` legge/scrive via mTLS se necessario o tramite `oracle`) |
| **Trasporto (`net.tls.mode`)** | `requireTLS` (`ca.crt` + `identity-db.pem`) | `requireTLS` (`ca.crt` + `certificate-db.pem`) |
| **Autenticazione** | `authorization: enabled` (`SCRAM-SHA-256`) | `authorization: enabled` (`SCRAM-SHA-256`) |
| **Server-side JS** | `security.javascriptEnabled: false` (`--noscripting`) | `security.javascriptEnabled: false` (`--noscripting`) |
| **Protezione NoSQLi (`CWE-943`)** | Struct BSON Go (`mongo-driver/v2`) + rifiuto `$` / `.` / `\x00` + `$jsonSchema` strict (`additionalProperties: false`) | Struct BSON Go (`mongo-driver/v2`) + regex hex/SHA strict + `$jsonSchema` |

---

## 2. Entity-Relationship Diagram (Logico)

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : "owns"
    USERS ||--o{ AUTH_AUDIT_LOG : "generates"
    JOBS ||--o| SBOMS : "produces (via commitSHA / sbomHashSHA256)"
    JOBS ||--o| CERTIFICATES : "anchors (via commitSHA)"
    SBOMS ||--o{ CERTIFICATES : "referenced by sbomHashSHA256"

    USERS {
        objectId _id PK
        string username UK
        string email UK
        string passwordHashArgon2id
        string role
        bool active
        date createdAt
    }

    SESSIONS {
        objectId _id PK
        string tokenHash UK
        objectId userId FK
        string role
        date expiresAt
        date createdAt
    }

    AUTH_AUDIT_LOG {
        objectId _id PK
        objectId userId FK
        string eventType
        string ipHash
        bool success
        date timestamp
    }

    JOBS {
        objectId _id PK
        string jobId UK
        string canonicalRepoURL
        string owner
        string repo
        string commitSHA
        string sourceDigestSHA256
        string state
        date createdAt
    }

    SBOMS {
        objectId _id PK
        string sbomHashSHA256 UK
        string commitSHA
        bool vendoredCodeDetected
        binData rawJSON
        date createdAt
    }

    CERTIFICATES {
        objectId _id PK
        string certHashSHA256 UK
        string sbomHashSHA256 FK
        string commitSHA
        string overallVerdict
        date issuedAt
        date expiresAt
        bool revoked
    }
```

---

## 3. Istanza 1 — Identity DB (`eth_adam_identity`)

Definita in [init-identity.js](../../deploy/mongo/init-identity.js).

### 3.1 Collection `users`
- **`additionalProperties: false`**
- **Campi**:
  - `_id`: `objectId`
  - `username`: `string`, richiesto, `3..64` caratteri, **unique index** (`{ username: 1 }`)
  - `email`: `string`, richiesto, `5..254` caratteri, **unique index** (`{ email: 1 }`)
  - `passwordHashArgon2id`: `string`, richiesto, `minLength: 32`
  - `role`: `string`, richiesto, enum `["DEVELOPER", "REQUESTER"]`
  - `active`: `bool`, richiesto
  - `createdAt`: `date`, richiesto

### 3.2 Collection `sessions`
- **`additionalProperties: false`**
- **Campi**:
  - `_id`: `objectId`
  - `tokenHash`: `string`, richiesto, esattamente `64` caratteri hex (SHA-256 del token opaco), **unique index** (`{ tokenHash: 1 }`)
  - `userId`: `objectId`, richiesto
  - `role`: `string`, richiesto, enum `["DEVELOPER", "REQUESTER"]`
  - `expiresAt`: `date`, richiesto, **TTL index** (`{ expiresAt: 1 }, { expireAfterSeconds: 0 }`)
  - `createdAt`: `date`, richiesto

### 3.3 Collection `auth_audit_log` *(Append-Only — `AC-INT-LOGIN-01`)*
- **`additionalProperties: false`**
- **Campi**:
  - `_id`: `objectId`
  - `userId`: `objectId`, opzionale (assente sui login falliti per utente sconosciuto)
  - `eventType`: `string`, richiesto, `2..64` caratteri (es. `REGISTER_OK`, `LOGIN_OK`, `LOGIN_FAIL`, `LOGOUT`)
  - `ipHash`: `string`, richiesto, `64` caratteri hex (SHA-256 salato dell'IP client)
  - `success`: `bool`, richiesto
  - `timestamp`: `date`, richiesto, **index** (`{ timestamp: -1 }`)

### 3.4 Ruolo Applicativo (`ethAdamAuthAppRole`)
L'utente applicativo (`IDENTITY_DB_APP_USER`, default `auth_app`) possiede esclusivamente:
- `users`: `find`, `insert`, `update`
- `sessions`: `find`, `insert`, `remove`
- `auth_audit_log`: **`find`, `insert`** *(nessun permesso di `update` o `remove`)*

---

## 4. Istanza 2 — Certificate & SBOM DB (`eth_adam_certs`)

Definita in [init-cert.js](../../deploy/mongo/init-cert.js).

### 4.1 Collection `jobs`
- **Campi validati**:
  - `_id`: `objectId`
  - `jobId`: `string`, richiesto, `8..64` caratteri, **unique index** (`{ jobId: 1 }`)
  - `canonicalRepoURL`: `string`, richiesto
  - `owner`: `string`, richiesto
  - `repo`: `string`, richiesto
  - `commitSHA`: `string`, richiesto, pattern `^[0-9a-f]{40}$`
  - `sourceDigestSHA256`: `string`, opzionale finché `FETCHING` non termina
  - `state`: `string`, richiesto, enum `["SUBMITTED", "AWAITING_CONFIRMATION", "FETCHING", "ANALYZING", "AGGREGATING", "PROVING", "MONITOR_CHECK", "CERTIFIED", "REJECTED", "EXPIRED", "REVOKED"]`
  - `createdAt`: `date`, richiesto

### 4.2 Collection `sboms` *(Content-Addressed)*
- **Campi validati**:
  - `_id`: `objectId`
  - `sbomHashSHA256`: `string`, richiesto, pattern `^[0-9a-f]{64}$`, **unique index** (`{ sbomHashSHA256: 1 }`)
  - `commitSHA`: `string`, richiesto, pattern `^[0-9a-f]{40}$`
  - `vendoredCodeDetected`: `bool`, richiesto (`AC-INT-SBOM-01`)
  - `rawJSON`: `binData`, richiesto *(byte canonici CycloneDX JSON esatti di cui viene verificato l'hash dal client `viem`)*
  - `createdAt`: `date`, richiesto

### 4.3 Collection `certificates` *(Content-Addressed)*
- **Campi validati**:
  - `_id`: `objectId`
  - `certHashSHA256`: `string`, richiesto, pattern `^[0-9a-f]{64}$`, **unique index** (`{ certHashSHA256: 1 }`)
  - `sbomHashSHA256`: `string`, richiesto, pattern `^[0-9a-f]{64}$`
  - `commitSHA`: `string`, richiesto, pattern `^[0-9a-f]{40}$`, **index** (`{ commitSHA: 1 }`)
  - `overallVerdict`: `string`, richiesto, enum `["PASS", "FAIL", "ERROR"]`
  - `issuedAt`: `date`, richiesto
  - `expiresAt`: `date`, richiesto
  - `revoked`: `bool`, richiesto

### 4.4 Utente Applicativo
L'utente applicativo (`CERT_DB_APP_USER`, default `oracle_app`) dispone del ruolo `readWrite` sul solo DB `eth_adam_certs`.

---

## 5. Dati Esplicitamente Esclusi dalla Persistenza

Per *Least Privilege* e minimizzazione della superficie di attacco, **non devono mai essere salvati su nessuna delle due istanze MongoDB**:
1. **GitHub Personal Access Token (`githubToken` / PAT)**: trattenuto esclusivamente in RAM durante `resolve` / `clone` e azzerato subito dopo.
2. **Password in chiaro** o cookie di sessione grezzi (solo hash Argon2id in `users` e SHA-256 `tokenHash` in `sessions`).
3. **Codice sorgente clonato o `.git`**: elaborato in snapshot effimeri read-only e rimosso al termine del job (`sourceDigestSHA256` ne traccia l'impronta).
