package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"

	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

const (
	statusTimeout = 10 * time.Second
	// How long after an uncertain submission a certificate cannot be called absent:
	// it matches the oracle's reconciler, which looks at a job again after 90 s.
	uncertainWindow = 90 * time.Second
	// Besu refuses eth_getLogs over a wider range, bounds included.
	maxLogsBlockRange = uint64(5000)
)

// certificateRecord mirrors CertificateRegistry.CertificateRecord.
type certificateRecord struct {
	CertHash     [32]byte
	SbomHash     [32]byte
	CommitHash   [32]byte
	SourceDigest [32]byte
	Issuer       common.Address
	IssuedAt     uint64
	ExpiresAt    uint64
	Revoked      bool
	Exists       bool
}

// nodeView is what one Besu node knows about a certificate. err means the node
// did not give a complete answer, so it cannot support ABSENT.
type nodeView struct {
	node      *ethclient.Client
	found     bool
	revoked   bool
	pendingTx bool
	err       error
}

// CertificateStatus never reports ABSENT while the certificate may still reach the chain.
func (c *besuChainClient) CertificateStatus(
	ctx context.Context,
	certHash string,
) (schema.MonitorCertificateStatus, error) {
	var none schema.MonitorCertificateStatus
	if err := validate.SHA256Hex(certHash); err != nil {
		return none, fmt.Errorf("invalid certHash: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, c.statusTimeout)
	defer cancel()

	// A busy signer means a submission is running; holding the lock keeps new ones from starting.
	signerIdle := c.oracle.mu.TryLock()
	if signerIdle {
		defer c.oracle.mu.Unlock()
	}

	hash := common.HexToHash(certHash)
	var holders []*ethclient.Client
	var failures []error
	answered, revoked, pendingTx := 0, false, false
	views := c.inspectNodes(ctx, hash)
	for _, view := range views {
		if view.found {
			holders = append(holders, view.node)
			revoked = revoked || view.revoked
		}
		if view.err != nil {
			failures = append(failures, view.err)
			continue
		}
		answered++
		pendingTx = pendingTx || view.pendingTx
	}

	unsettled := c.mayStillLand(signerIdle)

	switch {
	case len(holders) > 0:
		return c.registeredStatus(ctx, holders, hash, revoked)
	case answered == 0:
		return none, fmt.Errorf("no Besu node answered: %w", errors.Join(failures...))
	case unsettled || answered < len(views) || pendingTx:
		return schema.MonitorCertificateStatus{Status: schema.AnchorPending}, nil
	default:
		return schema.MonitorCertificateStatus{Status: schema.AnchorAbsent}, nil
	}
}

// mayStillLand reports whether a submission the nodes do not show yet could still
// reach the chain. It runs after the node reads, so that it also sees those that
// arrived meanwhile. signerIdle says that the caller holds the signer lock.
func (c *besuChainClient) mayStillLand(signerIdle bool) bool {
	return !signerIdle ||
		c.oracle.submissions.Load() > 0 ||
		c.now().Sub(c.oracle.uncertainAt) < uncertainWindow
}

// inspectNodes queries the configured nodes in parallel, with half of the time
// budget each, so that a hung node leaves room to read the logs from the other.
func (c *besuChainClient) inspectNodes(ctx context.Context, certHash common.Hash) []nodeView {
	nodes := []*ethclient.Client{c.primary}
	if c.fallback != nil {
		nodes = append(nodes, c.fallback)
	}
	ctx, cancel := context.WithTimeout(ctx, c.statusTimeout/2)
	defer cancel()

	views := make([]nodeView, len(nodes))
	var wg sync.WaitGroup
	for i, node := range nodes {
		wg.Go(func() { views[i] = c.inspectNode(ctx, node, certHash) })
	}
	wg.Wait()
	return views
}

// inspectNode reads the oracle nonces before the record: in the other order a
// transaction mined between the two reads would look absent.
func (c *besuChainClient) inspectNode(ctx context.Context, node *ethclient.Client, certHash common.Hash) nodeView {
	confirmed, confirmedErr := node.NonceAt(ctx, c.oracle.addr, nil)
	pending, pendingErr := node.PendingNonceAt(ctx, c.oracle.addr)
	record, found, recordErr := c.readRecord(ctx, node, certHash)
	return nodeView{
		node:      node,
		found:     found,
		revoked:   record.Revoked,
		pendingTx: pending > confirmed,
		err:       errors.Join(confirmedErr, pendingErr, recordErr),
	}
}

// readRecord reports found=false with a nil error only on a CertificateNotFound revert.
func (c *besuChainClient) readRecord(
	ctx context.Context,
	node *ethclient.Client,
	certHash common.Hash,
) (certificateRecord, bool, error) {
	var none certificateRecord
	calldata, err := c.registryABI.Pack("getCertificate", certHash)
	if err != nil {
		return none, false, fmt.Errorf("pack getCertificate calldata: %w", err)
	}
	raw, err := node.CallContract(ctx, ethereum.CallMsg{To: &c.registry, Data: calldata}, nil)
	if c.isCertificateNotFound(err) {
		return none, false, nil
	}
	if err != nil {
		return none, false, fmt.Errorf("call getCertificate: %w", err)
	}
	out, err := c.registryABI.Unpack("getCertificate", raw)
	if err != nil {
		return none, false, fmt.Errorf("decode getCertificate result: %w", err)
	}
	record := *abi.ConvertType(out[0], new(certificateRecord)).(*certificateRecord)
	if !record.Exists || record.CertHash != certHash {
		return none, false, errors.New("getCertificate returned an unexpected record")
	}
	return record, true, nil
}

func (c *besuChainClient) isCertificateNotFound(err error) bool {
	var dataErr rpc.DataError
	if !errors.As(err, &dataErr) {
		return false
	}
	encoded, ok := dataErr.ErrorData().(string)
	if !ok {
		return false
	}
	data, err := hexutil.Decode(encoded)
	if err != nil {
		return false
	}
	id := c.registryABI.Errors["CertificateNotFound"].ID
	return bytes.HasPrefix(data, id[:4])
}

type anchorEvents struct {
	registerTx string
	revokeTx   string
	reason     string
}

// registeredStatus takes the transaction hashes from the first holder whose logs are complete.
func (c *besuChainClient) registeredStatus(
	ctx context.Context,
	holders []*ethclient.Client,
	certHash common.Hash,
	revoked bool,
) (schema.MonitorCertificateStatus, error) {
	var failures []error
	for _, node := range holders {
		events, err := c.readAnchorEvents(ctx, node, certHash)
		if err == nil && revoked && events.revokeTx == "" {
			err = errors.New("revocation log not found")
		}
		if err != nil {
			failures = append(failures, err)
			continue
		}
		status := schema.MonitorCertificateStatus{Status: schema.AnchorRegistered, TxHash: events.registerTx}
		if revoked {
			status.Revoked = true
			status.RevocationTxHash = events.revokeTx
			status.RevocationReason = events.reason
		}
		return status, nil
	}
	return schema.MonitorCertificateStatus{}, errors.Join(failures...)
}

// readAnchorEvents scans backwards from the latest block down to the registration;
// a revocation can only be in the same or a later range.
func (c *besuChainClient) readAnchorEvents(
	ctx context.Context,
	node *ethclient.Client,
	certHash common.Hash,
) (anchorEvents, error) {
	var events anchorEvents
	to, err := node.BlockNumber(ctx)
	if err != nil {
		return events, fmt.Errorf("fetch latest block: %w", err)
	}
	topics := [][]common.Hash{
		{c.registryABI.Events["CertificateRegistered"].ID, c.registryABI.Events["CertificateRevoked"].ID},
		{certHash},
	}
	for {
		from := uint64(0)
		if to >= maxLogsBlockRange {
			from = to - maxLogsBlockRange + 1
		}
		logs, err := node.FilterLogs(ctx, ethereum.FilterQuery{
			FromBlock: new(big.Int).SetUint64(from),
			ToBlock:   new(big.Int).SetUint64(to),
			Addresses: []common.Address{c.registry},
			Topics:    topics,
		})
		if err != nil {
			return events, fmt.Errorf("fetch logs of blocks %d-%d: %w", from, to, err)
		}
		for _, entry := range logs {
			if entry.Topics[0] == topics[0][0] {
				events.registerTx = entry.TxHash.Hex()
				continue
			}
			values, err := c.registryABI.Unpack("CertificateRevoked", entry.Data)
			if err != nil {
				return events, fmt.Errorf("decode revocation log: %w", err)
			}
			reason, ok := values[0].(string)
			if !ok {
				return events, errors.New("unexpected revocation reason type")
			}
			events.revokeTx, events.reason = entry.TxHash.Hex(), reason
		}
		if events.registerTx != "" {
			return events, nil
		}
		if from == 0 {
			return events, errors.New("registration log not found")
		}
		to = from - 1
	}
}
