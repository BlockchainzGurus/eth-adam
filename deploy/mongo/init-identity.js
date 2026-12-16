// Inizializzazione schema JSON e utente least-privilege per Identity DB
const dbName = "eth_adam_identity";
const idDb = db.getSiblingDB(dbName);

idDb.createCollection("users", {
  validator: {
    $jsonSchema: {
      bsonType: "object",
      required: ["username", "email", "passwordHashArgon2id", "role", "active", "createdAt"],
      additionalProperties: false,
      properties: {
        _id: { bsonType: "objectId" },
        username: { bsonType: "string", minLength: 3, maxLength: 64 },
        email: { bsonType: "string", minLength: 5, maxLength: 254 },
        passwordHashArgon2id: { bsonType: "string", minLength: 32 },
        role: { enum: ["DEVELOPER", "REQUESTER"] },
        active: { bsonType: "bool" },
        createdAt: { bsonType: "date" }
      }
    }
  }
});
idDb.users.createIndex({ username: 1 }, { unique: true });
idDb.users.createIndex({ email: 1 }, { unique: true });

idDb.createCollection("sessions", {
  validator: {
    $jsonSchema: {
      bsonType: "object",
      required: ["tokenHash", "userId", "role", "expiresAt", "createdAt"],
      additionalProperties: false,
      properties: {
        _id: { bsonType: "objectId" },
        tokenHash: { bsonType: "string", minLength: 64, maxLength: 64 },
        userId: { bsonType: "objectId" },
        role: { enum: ["DEVELOPER", "REQUESTER"] },
        expiresAt: { bsonType: "date" },
        createdAt: { bsonType: "date" }
      }
    }
  }
});
idDb.sessions.createIndex({ tokenHash: 1 }, { unique: true });
idDb.sessions.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 });

// Audit log append-only (AC-INT-LOGIN-01)
idDb.createCollection("auth_audit_log", {
  validator: {
    $jsonSchema: {
      bsonType: "object",
      required: ["eventType", "ipHash", "success", "timestamp"],
      additionalProperties: false,
      properties: {
        _id: { bsonType: "objectId" },
        userId: { bsonType: "objectId" },
        eventType: { bsonType: "string", minLength: 2, maxLength: 64 },
        ipHash: { bsonType: "string", minLength: 64, maxLength: 64 },
        success: { bsonType: "bool" },
        timestamp: { bsonType: "date" }
      }
    }
  }
});
idDb.auth_audit_log.createIndex({ timestamp: -1 });

// Ruolo personalizzato append-only per auth_audit_log (solo insert e find, niente update/delete)
idDb.createRole({
  role: "ethAdamAuthAppRole",
  privileges: [
    { resource: { db: dbName, collection: "users" }, actions: ["find", "insert", "update"] },
    { resource: { db: dbName, collection: "sessions" }, actions: ["find", "insert", "remove"] },
    { resource: { db: dbName, collection: "auth_audit_log" }, actions: ["find", "insert"] }
  ],
  roles: []
});

const appUser = process.env.IDENTITY_DB_APP_USER || "auth_app";
const appPass = process.env.IDENTITY_DB_APP_PASS || "CHANGE_ME_IDENTITY_APP";

idDb.createUser({
  user: appUser,
  pwd: appPass,
  roles: [{ role: "ethAdamAuthAppRole", db: dbName }]
});
