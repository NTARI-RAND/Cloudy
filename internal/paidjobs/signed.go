package paidjobs

import (
	"crypto/ed25519"
	"time"

	"github.com/NTARI-RAND/sohocloud-protocol/canon"
)

// Signed messages members send to Cloudy for paid jobs. Member and node keys
// never reach Cloudy: each message is signed on the member's device (or, for
// an owner claim, by the computer's own agent) and only verified here. The
// signed bytes are canonical (sohocloud-protocol canon), tagged per message
// type, and include the platform, so a signature cannot be replayed as a
// different message or on a different Cloudy network.
const (
	domainOwnerClaim = "cloudy/paidjobs/owner-claim/v0"
	domainOffer      = "cloudy/paidjobs/offer/v0"
	domainOrder      = "cloudy/paidjobs/order/v0"
)

// OwnerClaim is signed by a computer's own node key: "this computer's
// earnings go to Account". Only whoever controls the computer can make one,
// so it is the proof that a producer owns the computer they set prices for.
// The agent makes it (cloudy-agent -claim-owner). A later claim replaces an
// earlier one, so a computer can change hands.
type OwnerClaim struct {
	Platform string    `json:"platform"`
	NodeID   string    `json:"node_id"`
	Account  string    `json:"account"` // the producer's account ID, hex
	IssuedAt time.Time `json:"issued_at"`
	Sig      []byte    `json:"sig"`
}

func (c *OwnerClaim) bytes() []byte {
	return canon.New(domainOwnerClaim).String(c.Platform).String(c.NodeID).String(c.Account).Time(c.IssuedAt).Sum()
}

// Sign signs the claim with the computer's node key.
func (c *OwnerClaim) Sign(node ed25519.PrivateKey) { c.Sig = ed25519.Sign(node, c.bytes()) }

// Verify checks the claim against the computer's node public key.
func (c *OwnerClaim) Verify(node ed25519.PublicKey) bool {
	return len(node) == ed25519.PublicKeySize && ed25519.Verify(node, c.bytes(), c.Sig)
}

// SignedOffer is a producer's prices for one computer, signed with the
// producer's member key. Rate is a plain decimal per kWh ("0.12"), DrawMilliW
// the power draw while running, Margin in hundredths of a percent (decision
// 0003). A later offer replaces an earlier one for later orders only.
type SignedOffer struct {
	Platform   string    `json:"platform"`
	NodeID     string    `json:"node_id"`
	Producer   string    `json:"producer"` // account ID, hex
	Rate       string    `json:"rate"`
	DrawMilliW uint64    `json:"draw_milliw"`
	Margin     int64     `json:"margin"`
	IssuedAt   time.Time `json:"issued_at"`
	Sig        []byte    `json:"sig"`
}

func (o *SignedOffer) bytes() []byte {
	return canon.New(domainOffer).String(o.Platform).String(o.NodeID).String(o.Producer).
		String(o.Rate).Uint64(o.DrawMilliW).Int64(o.Margin).Time(o.IssuedAt).Sum()
}

// Sign signs the offer with the producer's member key.
func (o *SignedOffer) Sign(member ed25519.PrivateKey) { o.Sig = ed25519.Sign(member, o.bytes()) }

// Verify checks the offer against the producer's member public key.
func (o *SignedOffer) Verify(member ed25519.PublicKey) bool {
	return len(member) == ed25519.PublicKeySize && ed25519.Verify(member, o.bytes(), o.Sig)
}

// SignedOrder is a buyer's order for a job on one computer, signed with the
// buyer's member key. MaxAmount is the price the buyer saw for MaxRunMillis
// (GET /paid/estimate); Cloudy refuses the order if the hold would be more.
// Nonce lets a buyer send two otherwise identical orders
// in the same instant; Cloudy refuses the exact same order twice.
type SignedOrder struct {
	Platform       string    `json:"platform"`
	Buyer          string    `json:"buyer"` // account ID, hex
	NodeID         string    `json:"node_id"`
	WorkloadType   string    `json:"workload_type"`
	ContainerImage string    `json:"container_image"`
	CPUCores       int64     `json:"cpu_cores"`
	RAMMB          int64     `json:"ram_mb"`
	StorageGB      int64     `json:"storage_gb"`
	GPURequired    bool      `json:"gpu_required"`
	MaxRunMillis   uint64    `json:"max_run_ms"`
	MaxAmount      string    `json:"max_amount"` // the most the buyer accepts to have held, exact: "3/5000" or "0.0006"
	IssuedAt       time.Time `json:"issued_at"`
	Nonce          uint64    `json:"nonce"`
	Sig            []byte    `json:"sig"`
}

func (o *SignedOrder) bytes() []byte {
	return canon.New(domainOrder).String(o.Platform).String(o.Buyer).String(o.NodeID).
		String(o.WorkloadType).String(o.ContainerImage).Int64(o.CPUCores).Int64(o.RAMMB).
		Int64(o.StorageGB).Bool(o.GPURequired).Uint64(o.MaxRunMillis).String(o.MaxAmount).Time(o.IssuedAt).
		Uint64(o.Nonce).Sum()
}

// Sign signs the order with the buyer's member key.
func (o *SignedOrder) Sign(member ed25519.PrivateKey) { o.Sig = ed25519.Sign(member, o.bytes()) }

// Verify checks the order against the buyer's member public key.
func (o *SignedOrder) Verify(member ed25519.PublicKey) bool {
	return len(member) == ed25519.PublicKeySize && ed25519.Verify(member, o.bytes(), o.Sig)
}
