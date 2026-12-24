package main

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/NTARI-RAND/sohocloud-protocol/identity"

	"github.com/NTARI-RAND/Cloudy/internal/consumerapi"
	"github.com/NTARI-RAND/Cloudy/internal/escrow"
	"github.com/NTARI-RAND/Cloudy/internal/noderelay"
	"github.com/NTARI-RAND/Cloudy/internal/paidapi"
	"github.com/NTARI-RAND/Cloudy/internal/paidjobs"
)

// paidConfig turns on paid jobs (decisions 0002, 0003; test money only).
type paidConfig struct {
	Enabled   bool
	AdminAddr string        // local-only address for the operator's test-money route
	Every     time.Duration // upkeep interval: retry unclear placements, close expired holds
}

// newPaid builds the paid-jobs service on the relay: jobs are placed with the
// orchestrator under the operator credential, and the relay's three hooks
// (hand-off, report, decline) are attached in one step.
func newPaid(platform, orchestrator string, auth func(*http.Request) error, relay *noderelay.Relay, members *consumerapi.Server) (*paidapi.API, error) {
	esc := escrow.New()
	svc := paidjobs.NewService(esc, paidjobs.PlaceViaOrchestrator(orchestrator, auth))
	svc.Attach(relay, func(err error) { log.Printf("cloudyd: paid jobs: %v", err) })
	return paidapi.New(paidapi.Config{
		Platform: platform,
		Service:  svc,
		Escrow:   esc,
		NodeKey: func(id string) (ed25519.PublicKey, bool) {
			return relay.NodeKey(identity.NodeID(id))
		},
		AccountKey: members.AccountKey,
	})
}

// localOnly refuses an admin address that is reachable from other machines:
// the test-money route has no login of its own.
func localOnly(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("-admin-addr %q: %w", addr, err)
	}
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("-admin-addr %q must be a loopback address such as 127.0.0.1:8089: the test-money route has no login", addr)
}

// servePaidAdmin serves the admin route on its own local-only listener.
func servePaidAdmin(ctx context.Context, addr string, api *paidapi.API) error {
	if err := localOnly(addr); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: api.AdminHandler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("cloudyd: paid-jobs admin: %v", err)
		}
	}()
	return nil
}
