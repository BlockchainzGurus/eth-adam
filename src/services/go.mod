module eth-adam/services

go 1.27

// Dipendenze applicative da aggiungere con `go get` quando si implementa la persistenza/client esterni:
// - github.com/jackc/pgx/v5 (PostgreSQL 19 Identity DB e Certificate/SBOM DB con query parametrizzate)
// - golang.org/x/crypto (Argon2id hashing password)
// - github.com/ethereum/go-ethereum (client Besu e binding abigen)
// - google.golang.org/genai (Google Gemini API)
