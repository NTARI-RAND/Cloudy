package opcred

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/NTARI-RAND/sohocloud-protocol/operator"
)

// transmissionNonceLen is the fresh CSPRNG nonce length per transmission:
// twice the protocol's MinNonceLen, matching the coordinator's own choice for
// conformance nonces.
const transmissionNonceLen = 2 * operator.MinNonceLen

// signingPairs is the fixed cycle of all unordered distinct index pairs
// (i < j) out of the seven key indices — 21 pairs. Walking this cycle spreads
// signing evenly across all seven keys, which both exercises rotation and
// feeds the coordinator's per-key usage accounting evenly.
var signingPairs = buildSigningPairs()

func buildSigningPairs() [][2]int {
	var pairs [][2]int
	for i := 0; i < operator.KeyIndexCount; i++ {
		for j := i + 1; j < operator.KeyIndexCount; j++ {
			pairs = append(pairs, [2]int{i, j})
		}
	}
	return pairs
}

// TransmissionSigner produces signed OperatorTransmissions for live
// coordinator traffic. It rotates through all 21 distinct key pairs, issues a
// fresh CSPRNG nonce per transmission, and keeps Seq strictly increasing.
//
// Seq is initialized to the construction-time UnixNano so it stays monotone
// across process restarts WITHOUT disk state: the coordinator's replay window
// is scoped per (operator, coordinator) and only requires that Seq advance.
// If durable persistence is later wanted, the seam is this one field.
//
// TransmissionSigner produces the protocol struct only; transport encoding
// (the operator header) is the coordination client's job, not this package's.
type TransmissionSigner struct {
	mu         sync.Mutex
	operatorID string
	ks         *Keyset
	pairCursor int
	seq        uint64
	now        func() time.Time
	rand       io.Reader
}

// NewTransmissionSigner returns a signer over the keyset for operatorID.
func NewTransmissionSigner(operatorID string, ks *Keyset) *TransmissionSigner {
	s := &TransmissionSigner{
		operatorID: operatorID,
		ks:         ks,
		now:        time.Now,
		rand:       rand.Reader,
	}
	s.seq = uint64(s.now().UnixNano())
	return s
}

// Next returns the next signed transmission: fresh nonce, strictly increased
// Seq, current timestamp, and the next key pair in the rotation cycle.
func (s *TransmissionSigner) Next() (operator.OperatorTransmission, error) {
	tx, err := s.nextFields()
	if err != nil {
		return operator.OperatorTransmission{}, err
	}
	if err := s.ks.signTransmission(&tx, tx.Idx0, tx.Idx1); err != nil {
		return operator.OperatorTransmission{}, err
	}
	return tx, nil
}

// AuthorizeUpgrade binds the pending ML-DSA-65 keyset to the destination
// coordinator using the operator's current Ed25519 keys.
func (s *TransmissionSigner) AuthorizeUpgrade(coordinatorID string, replacement *Keyset) (operator.OperatorTransmission, error) {
	if coordinatorID == "" || replacement == nil || s.ks.Algorithm() != operator.AlgoEd25519 || replacement.Algorithm() != operator.AlgoMLDSA65 {
		return operator.OperatorTransmission{}, operator.ErrInvalidReplacementKeyset
	}
	for i := 0; i < operator.KeyIndexCount; i++ {
		for j := 0; j < operator.KeyIndexCount; j++ {
			if subtle.ConstantTimeCompare(s.ks.seed(i), replacement.seed(j)) == 1 {
				return operator.OperatorTransmission{}, fmt.Errorf("opcred: cannot reuse a legacy seed in the replacement keyset")
			}
		}
	}

	tx, err := s.nextFields()
	if err != nil {
		return operator.OperatorTransmission{}, err
	}
	payload := tx.KeysetUpgradeBytes(coordinatorID, replacement.PublicKeys())
	tx.Sig0 = ed25519.Sign(s.ks.priv[tx.Idx0], payload)
	tx.Sig1 = ed25519.Sign(s.ks.priv[tx.Idx1], payload)
	return tx, nil
}

func (s *TransmissionSigner) nextFields() (operator.OperatorTransmission, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	pair := signingPairs[s.pairCursor%len(signingPairs)]
	s.pairCursor++

	nonce := make([]byte, transmissionNonceLen)
	if _, err := io.ReadFull(s.rand, nonce); err != nil {
		return operator.OperatorTransmission{}, fmt.Errorf("opcred: read nonce: %w", err)
	}

	s.seq++
	tx := operator.OperatorTransmission{
		OperatorID: s.operatorID,
		TsUnixNano: s.now().UnixNano(),
		Nonce:      nonce,
		Seq:        s.seq,
		Algo:       s.ks.Algorithm(),
		Idx0:       pair[0],
		Idx1:       pair[1],
	}
	return tx, nil
}
