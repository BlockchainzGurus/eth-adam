package main

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"

	pkgcrypto "eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

const (
	defaultRPCTimeout      = 10 * time.Second
	defaultPollInterval    = 250 * time.Millisecond
	defaultTxSubmitTimeout = 45 * time.Second
	minTxGasLimit          = uint64(100_000)
)

const certificateRegistryABIJSON = `[
	{
		"type": "function",
		"name": "registerCertificate",
		"inputs": [
			{"name": "certHash", "type": "bytes32"},
			{"name": "sbomHash", "type": "bytes32"},
			{"name": "commitHash", "type": "bytes32"},
			{"name": "sourceDigest", "type": "bytes32"},
			{"name": "expiresAt", "type": "uint64"},
			{"name": "proof", "type": "bytes"},
			{"name": "publicInputs", "type": "bytes"}
		],
		"outputs": [],
		"stateMutability": "nonpayable"
	},
	{
		"type": "function",
		"name": "revokeCertificate",
		"inputs": [
			{"name": "certHash", "type": "bytes32"},
			{"name": "reason", "type": "string"}
		],
		"outputs": [],
		"stateMutability": "nonpayable"
	},
	{
		"type": "function",
		"name": "getCertificate",
		"inputs": [{"name": "certHash", "type": "bytes32"}],
		"outputs": [{"name": "", "type": "tuple", "components": [
			{"name": "certHash", "type": "bytes32"},
			{"name": "sbomHash", "type": "bytes32"},
			{"name": "commitHash", "type": "bytes32"},
			{"name": "sourceDigest", "type": "bytes32"},
			{"name": "issuer", "type": "address"},
			{"name": "issuedAt", "type": "uint64"},
			{"name": "expiresAt", "type": "uint64"},
			{"name": "revoked", "type": "bool"},
			{"name": "exists", "type": "bool"}
		]}],
		"stateMutability": "view"
	},
	{
		"type": "event",
		"name": "CertificateRegistered",
		"anonymous": false,
		"inputs": [
			{"name": "certHash", "type": "bytes32", "indexed": true},
			{"name": "sbomHash", "type": "bytes32", "indexed": true},
			{"name": "commitHash", "type": "bytes32", "indexed": true},
			{"name": "sourceDigest", "type": "bytes32", "indexed": false},
			{"name": "issuer", "type": "address", "indexed": false},
			{"name": "issuedAt", "type": "uint64", "indexed": false},
			{"name": "expiresAt", "type": "uint64", "indexed": false}
		]
	},
	{
		"type": "event",
		"name": "CertificateRevoked",
		"anonymous": false,
		"inputs": [
			{"name": "certHash", "type": "bytes32", "indexed": true},
			{"name": "revoker", "type": "address", "indexed": true},
			{"name": "reason", "type": "string", "indexed": false}
		]
	},
	{
		"type": "error",
		"name": "CertificateNotFound",
		"inputs": [{"name": "certHash", "type": "bytes32"}]
	}
]`

type besuConfig struct {
	PrimaryURL      string
	FallbackURL     string
	RegistryAddr    string
	OraclePrivKey   string
	RevokerKey      string
	RPCTimeout      time.Duration
	PollInterval    time.Duration
	TxSubmitTimeout time.Duration
}

type signerAccount struct {
	mu   sync.Mutex
	key  *ecdsa.PrivateKey
	addr common.Address
	// submissions counts the queued and running ones.
	submissions atomic.Int32
	// uncertainAt is when a submission last failed with its transaction possibly out; guarded by mu.
	uncertainAt time.Time
}

type besuChainClient struct {
	primary         *ethclient.Client
	fallback        *ethclient.Client
	registry        common.Address
	registryABI     abi.ABI
	oracle          signerAccount
	revoker         signerAccount
	rpcTimeout      time.Duration
	pollInterval    time.Duration
	txSubmitTimeout time.Duration
	statusTimeout   time.Duration
	now             func() time.Time
}

func parseHexPrivateKey(name, raw string) (*ecdsa.PrivateKey, common.Address, error) {
	cleaned := strings.TrimSpace(raw)
	cleaned = strings.TrimPrefix(cleaned, "0x")
	cleaned = strings.TrimPrefix(cleaned, "0X")
	if len(cleaned) != 64 {
		return nil, common.Address{}, fmt.Errorf("%s must be a 32-byte hex private key", name)
	}
	key, err := ethcrypto.HexToECDSA(cleaned)
	if err != nil {
		return nil, common.Address{}, fmt.Errorf("invalid %s format", name)
	}
	return key, ethcrypto.PubkeyToAddress(key.PublicKey), nil
}

func dialBesuNode(ctx context.Context, rawURL string, timeout time.Duration) (*ethclient.Client, error) {
	httpClient := &http.Client{Timeout: timeout}
	rpcClient, err := rpc.DialOptions(ctx, rawURL, rpc.WithHTTPClient(httpClient))
	if err != nil {
		return nil, err
	}
	return ethclient.NewClient(rpcClient), nil
}

func dialBesuNodes(ctx context.Context, primaryURL, fallbackURL string, timeout time.Duration) (*ethclient.Client, *ethclient.Client, error) {
	primary, err := dialBesuNode(ctx, primaryURL, timeout)
	if err != nil {
		return nil, nil, fmt.Errorf("dial primary Besu RPC: %w", err)
	}
	if fallbackURL == "" {
		return primary, nil, nil
	}
	fallback, err := dialBesuNode(ctx, fallbackURL, timeout)
	if err != nil {
		primary.Close()
		return nil, nil, fmt.Errorf("dial fallback Besu RPC: %w", err)
	}
	return primary, fallback, nil
}

func newBesuChainClient(ctx context.Context, cfg besuConfig) (*besuChainClient, error) {
	if !common.IsHexAddress(cfg.RegistryAddr) {
		return nil, errors.New("invalid CERTIFICATE_REGISTRY_ADDRESS")
	}
	registry := common.HexToAddress(cfg.RegistryAddr)
	if registry == (common.Address{}) {
		return nil, errors.New("CERTIFICATE_REGISTRY_ADDRESS must not be the zero address")
	}
	parsedABI, err := abi.JSON(strings.NewReader(certificateRegistryABIJSON))
	if err != nil {
		return nil, fmt.Errorf("parse CertificateRegistry ABI: %w", err)
	}
	oracleKey, oracleAddr, err := parseHexPrivateKey("ORACLE_SIGNER_PRIVATE_KEY", cfg.OraclePrivKey)
	if err != nil {
		return nil, err
	}
	revokerKey, revokerAddr, err := parseHexPrivateKey("REVOKER_SIGNER_PRIVATE_KEY", cfg.RevokerKey)
	if err != nil {
		return nil, err
	}
	if oracleAddr == revokerAddr {
		return nil, errors.New("ORACLE_SIGNER_PRIVATE_KEY and REVOKER_SIGNER_PRIVATE_KEY must belong to distinct accounts")
	}

	rpcTimeout := cfg.RPCTimeout
	if rpcTimeout <= 0 {
		rpcTimeout = defaultRPCTimeout
	}
	pollInterval := cfg.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}
	txSubmitTimeout := cfg.TxSubmitTimeout
	if txSubmitTimeout <= 0 {
		txSubmitTimeout = defaultTxSubmitTimeout
	}
	primary, fallback, err := dialBesuNodes(ctx, cfg.PrimaryURL, cfg.FallbackURL, rpcTimeout)
	if err != nil {
		return nil, err
	}

	return &besuChainClient{
		primary:     primary,
		fallback:    fallback,
		registry:    registry,
		registryABI: parsedABI,
		// What an earlier run sent is unknown: it counts as possibly out.
		oracle:          signerAccount{key: oracleKey, addr: oracleAddr, uncertainAt: time.Now()},
		revoker:         signerAccount{key: revokerKey, addr: revokerAddr},
		rpcTimeout:      rpcTimeout,
		pollInterval:    pollInterval,
		txSubmitTimeout: txSubmitTimeout,
		statusTimeout:   statusTimeout,
		now:             time.Now,
	}, nil
}

func (c *besuChainClient) Close() {
	if c.primary != nil {
		c.primary.Close()
	}
	if c.fallback != nil {
		c.fallback.Close()
	}
}

func (c *besuChainClient) RegisterCertificate(ctx context.Context, req schema.MonitorEnforceRequest) (string, error) {
	if err := validate.SHA256Hex(req.CertHashSHA256); err != nil {
		return "", fmt.Errorf("invalid certHash: %w", err)
	}
	if err := validate.SHA256Hex(req.SBOMHashSHA256); err != nil {
		return "", fmt.Errorf("invalid sbomHash: %w", err)
	}
	if err := validate.SHA256Hex(req.Job.SourceDigestSHA256); err != nil {
		return "", fmt.Errorf("invalid sourceDigest: %w", err)
	}
	commitBytes32Hex, err := pkgcrypto.CommitSHAToBytes32Hex(req.Job.CommitSHA)
	if err != nil {
		return "", fmt.Errorf("invalid commitSha: %w", err)
	}
	expiresUnix := req.Job.ExpiresAt.UTC().Unix()
	if expiresUnix <= 0 {
		return "", errors.New("expiresAt must be a positive unix timestamp")
	}

	calldata, err := c.registryABI.Pack(
		"registerCertificate",
		common.HexToHash(req.CertHashSHA256),
		common.HexToHash(req.SBOMHashSHA256),
		common.HexToHash(commitBytes32Hex),
		common.HexToHash(req.Job.SourceDigestSHA256),
		uint64(expiresUnix),
		req.Proof.ProofBytes,
		req.Proof.PublicInputs,
	)
	if err != nil {
		return "", fmt.Errorf("pack registerCertificate calldata: %w", err)
	}
	return c.submitTx(ctx, &c.oracle, calldata)
}

func (c *besuChainClient) RevokeCertificate(ctx context.Context, certHash, reason string) (string, error) {
	if err := validate.SHA256Hex(certHash); err != nil {
		return "", fmt.Errorf("invalid certHash: %w", err)
	}
	calldata, err := c.registryABI.Pack("revokeCertificate", common.HexToHash(certHash), reason)
	if err != nil {
		return "", fmt.Errorf("pack revokeCertificate calldata: %w", err)
	}
	return c.submitTx(ctx, &c.revoker, calldata)
}

func isJSONRPCError(err error) bool {
	var rpcErr rpc.Error
	return errors.As(err, &rpcErr)
}

func isAlreadyKnownTx(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "already known") || strings.Contains(msg, "known transaction")
}

func (c *besuChainClient) prepareTx(
	ctx context.Context,
	node *ethclient.Client,
	from common.Address,
	calldata []byte,
) (*big.Int, uint64, uint64, error) {
	callCtx, cancel := context.WithTimeout(ctx, c.rpcTimeout)
	defer cancel()

	chainID, err := node.ChainID(callCtx)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("fetch chainId: %w", err)
	}
	nonce, err := node.PendingNonceAt(callCtx, from)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("fetch pending nonce: %w", err)
	}
	estimated, err := node.EstimateGas(callCtx, ethereum.CallMsg{
		From: from,
		To:   &c.registry,
		Data: calldata,
	})
	if err != nil {
		return nil, 0, 0, fmt.Errorf("estimate gas: %w", err)
	}
	gasLimit := estimated + estimated/5
	if gasLimit < minTxGasLimit {
		gasLimit = minTxGasLimit
	}
	return chainID, nonce, gasLimit, nil
}

func (c *besuChainClient) prepareWithFailover(
	ctx context.Context,
	from common.Address,
	calldata []byte,
) (chainID *big.Int, nonce, gasLimit uint64, usedFallback bool, err error) {
	chainID, nonce, gasLimit, err = c.prepareTx(ctx, c.primary, from, calldata)
	if err == nil || isJSONRPCError(err) || c.fallback == nil || ctx.Err() != nil {
		return chainID, nonce, gasLimit, false, err
	}
	// #nosec G706 -- error comes from operator-configured Besu RPC transport
	log.Printf("[monitor] primary Besu RPC unavailable during tx preparation, retrying on fallback: %v", err)
	chainID, nonce, gasLimit, err = c.prepareTx(ctx, c.fallback, from, calldata)
	return chainID, nonce, gasLimit, true, err
}

func (c *besuChainClient) sendSignedOnce(ctx context.Context, node *ethclient.Client, signedTx *types.Transaction) error {
	callCtx, cancel := context.WithTimeout(ctx, c.rpcTimeout)
	defer cancel()
	return node.SendTransaction(callCtx, signedTx)
}

func (c *besuChainClient) broadcastWithFailover(
	ctx context.Context,
	signedTx *types.Transaction,
	startOnFallback bool,
) (bool, error) {
	if startOnFallback && c.fallback != nil {
		return true, c.sendSignedOnce(ctx, c.fallback, signedTx)
	}
	err := c.sendSignedOnce(ctx, c.primary, signedTx)
	if err == nil || isJSONRPCError(err) || c.fallback == nil || ctx.Err() != nil {
		return false, err
	}
	// #nosec G706 -- error comes from operator-configured Besu RPC transport
	log.Printf("[monitor] primary Besu RPC unavailable during broadcast, resending same signed tx on fallback: %v", err)
	fallbackErr := c.sendSignedOnce(ctx, c.fallback, signedTx)
	if fallbackErr != nil && isAlreadyKnownTx(fallbackErr) {
		return true, nil
	}
	return true, fallbackErr
}

func (c *besuChainClient) pollReceipt(ctx context.Context, node *ethclient.Client, txHash common.Hash) (*types.Receipt, error) {
	ticker := time.NewTicker(c.pollInterval)
	defer ticker.Stop()

	for {
		callCtx, cancel := context.WithTimeout(ctx, c.rpcTimeout)
		receipt, err := node.TransactionReceipt(callCtx, txHash)
		cancel()

		if err == nil {
			return receipt, nil
		}
		if !errors.Is(err, ethereum.NotFound) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

func (c *besuChainClient) waitReceiptWithFailover(
	ctx context.Context,
	txHash common.Hash,
	startOnFallback bool,
) (*types.Receipt, error) {
	if startOnFallback && c.fallback != nil {
		return c.pollReceipt(ctx, c.fallback, txHash)
	}
	receipt, err := c.pollReceipt(ctx, c.primary, txHash)
	if err == nil || isJSONRPCError(err) || c.fallback == nil || ctx.Err() != nil {
		return receipt, err
	}
	// #nosec G706 -- error comes from operator-configured Besu RPC transport
	log.Printf("[monitor] primary Besu RPC unavailable while waiting receipt, switching to fallback: %v", err)
	return c.pollReceipt(ctx, c.fallback, txHash)
}

func (c *besuChainClient) broadcastAndWait(
	ctx context.Context,
	signedTx *types.Transaction,
	startOnFallback bool,
) (*types.Receipt, error) {
	usedFallback, err := c.broadcastWithFailover(ctx, signedTx, startOnFallback)
	if err != nil {
		return nil, fmt.Errorf("broadcast transaction: %w", err)
	}
	receipt, err := c.waitReceiptWithFailover(ctx, signedTx.Hash(), usedFallback)
	if err != nil {
		return nil, fmt.Errorf("wait transaction receipt: %w", err)
	}
	return receipt, nil
}

func (c *besuChainClient) submitTx(ctx context.Context, signer *signerAccount, calldata []byte) (string, error) {
	// Counted before the lock, so that CertificateStatus also sees the queued ones.
	signer.submissions.Add(1)
	defer signer.submissions.Add(-1)
	signer.mu.Lock()
	defer signer.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return "", err
	}
	// A transaction may be out as soon as the broadcast starts: see it through even if the caller leaves.
	submitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.txSubmitTimeout)
	defer cancel()

	chainID, nonce, gasLimit, usedFallback, err := c.prepareWithFailover(submitCtx, signer.addr, calldata)
	if err != nil {
		return "", err
	}

	tx := types.NewTx(&types.LegacyTx{
		Nonce:    nonce,
		To:       &c.registry,
		Value:    big.NewInt(0),
		Gas:      gasLimit,
		GasPrice: big.NewInt(0),
		Data:     calldata,
	})
	signedTx, err := types.SignTx(tx, types.LatestSignerForChainID(chainID), signer.key)
	if err != nil {
		return "", fmt.Errorf("sign transaction: %w", err)
	}

	receipt, err := c.broadcastAndWait(submitCtx, signedTx, usedFallback)
	if err != nil {
		// A stalled node may still accept the transaction while every pool looks empty.
		signer.uncertainAt = c.now()
		return "", err
	}
	if receipt.Status != types.ReceiptStatusSuccessful {
		return "", fmt.Errorf("transaction %s reverted on-chain", signedTx.Hash().Hex())
	}
	return signedTx.Hash().Hex(), nil
}
