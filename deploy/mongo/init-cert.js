// Inizializzazione schema JSON e indici content-addressed per Certificate & SBOM DB
const dbName = "eth_adam_certs";
const certDb = db.getSiblingDB(dbName);

certDb.createCollection("jobs", {
  validator: {
    $jsonSchema: {
      bsonType: "object",
      required: ["jobId", "canonicalRepoURL", "owner", "repo", "commitSHA", "state", "createdAt"],
      properties: {
        _id: { bsonType: "objectId" },
        jobId: { bsonType: "string", minLength: 8, maxLength: 64 },
        canonicalRepoURL: { bsonType: "string" },
        owner: { bsonType: "string" },
        repo: { bsonType: "string" },
        commitSHA: { bsonType: "string", pattern: "^[0-9a-f]{40}$" },
        sourceDigestSHA256: { bsonType: "string" },
        state: {
          enum: [
            "SUBMITTED",
            "AWAITING_CONFIRMATION",
            "FETCHING",
            "ANALYZING",
            "AGGREGATING",
            "PROVING",
            "MONITOR_CHECK",
            "CERTIFIED",
            "REJECTED",
            "EXPIRED",
            "REVOKED"
          ]
        },
        createdAt: { bsonType: "date" }
      }
    }
  }
});
certDb.jobs.createIndex({ jobId: 1 }, { unique: true });

certDb.createCollection("sboms", {
  validator: {
    $jsonSchema: {
      bsonType: "object",
      required: ["sbomHashSHA256", "commitSHA", "vendoredCodeDetected", "rawJSON", "createdAt"],
      properties: {
        _id: { bsonType: "objectId" },
        sbomHashSHA256: { bsonType: "string", pattern: "^[0-9a-f]{64}$" },
        commitSHA: { bsonType: "string", pattern: "^[0-9a-f]{40}$" },
        vendoredCodeDetected: { bsonType: "bool" },
        rawJSON: { bsonType: "binData" },
        createdAt: { bsonType: "date" }
      }
    }
  }
});
certDb.sboms.createIndex({ sbomHashSHA256: 1 }, { unique: true });

certDb.createCollection("certificates", {
  validator: {
    $jsonSchema: {
      bsonType: "object",
      required: ["certHashSHA256", "sbomHashSHA256", "commitSHA", "overallVerdict", "issuedAt", "expiresAt", "revoked"],
      properties: {
        _id: { bsonType: "objectId" },
        certHashSHA256: { bsonType: "string", pattern: "^[0-9a-f]{64}$" },
        sbomHashSHA256: { bsonType: "string", pattern: "^[0-9a-f]{64}$" },
        commitSHA: { bsonType: "string", pattern: "^[0-9a-f]{40}$" },
        overallVerdict: { enum: ["PASS", "FAIL", "ERROR"] },
        issuedAt: { bsonType: "date" },
        expiresAt: { bsonType: "date" },
        revoked: { bsonType: "bool" }
      }
    }
  }
});
certDb.certificates.createIndex({ certHashSHA256: 1 }, { unique: true });
certDb.certificates.createIndex({ commitSHA: 1 });

const appUser = process.env.CERT_DB_APP_USER || "oracle_app";
const appPass = process.env.CERT_DB_APP_PASS || "CHANGE_ME_CERT_APP";

certDb.createUser({
  user: appUser,
  pwd: appPass,
  roles: [{ role: "readWrite", db: dbName }]
});
