// Command cloudyd is Cloudy's member-facing daemon: it serves the consumer
// JSON API (internal/consumerapi) that the React Native app talks to. This is
// the member-facing ingress cmd/cloudy's composition root said did not yet
// exist. Slice 1: onboarding, the Technology Tree, and the hardware Market.
// Slice 2: the four-leaf member economy — Drops (dialog-sealed record with
// honestly stand-in-labeled checkpoints), LBTAS assessments, credit spends
// (409 while the governed policy is escrow), and dispute filing/withdrawal.
//
// Honest about what it is (like cmd/cloudy): in-memory stores, an ephemeral
// platform, no durable persistence and no live coordination loop. Member keys
// never reach this process — every member artifact arrives client-signed and is
// only validated here; the steward and adjudicator private keys are discarded
// at startup, so no escrow->credit PolicyChange and no ruling is signable.
// Durable persistence, witness federation (lifecycle witnessing included),
// and the settlement + contribution slices are the named follow-ups.
//
// With -orchestrator set, cloudyd also relays its members' computers to the
// orchestrator (decision 0001, internal/noderelay): agents call cloudyd's
// /v0 routes, and cloudyd forwards their signed messages under this
// frontend's operator credential, rolling up heartbeats and polls. Enrolled
// nodes come from -nodes (a stand-in for member-driven enrollment).
//
// With -paid-jobs as well, cloudyd runs paid jobs (decisions 0002, 0003) with
// test money: members' signed owner claims, offers and orders under /paid/,
// and an operator-only route to add test money on -admin-addr, which must be
// a loopback address.
package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/NTARI-RAND/Cloudy/internal/consumerapi"
)

func main() {
	addr := flag.String("addr", ":8088", "listen address for the consumer JSON API")
	platform := flag.String("platform", "cloudy", "platform identity (scopes member ids and every artifact)")
	limits := consumerapi.DefaultRequestLimits()
	flag.Int64Var(&limits.StructuredBytes, "request-bytes", limits.StructuredBytes, "maximum encoded JSON body bytes for structural consumer API writes")
	flag.Int64Var(&limits.ClaimBytes, "claim-request-bytes", limits.ClaimBytes, "maximum encoded JSON body bytes for claims including member-local narrative")
	var rc relayConfig
	flag.StringVar(&rc.Orchestrator, "orchestrator", "", "orchestrator base URL; when set, relay members' nodes to it (decision 0001)")
	flag.StringVar(&rc.OperatorID, "operator-id", "", "operator id this frontend enrolled under (cloudy-enroll -slug)")
	flag.StringVar(&rc.KeysDir, "operator-keys", "", "directory of the operator's 7 key-seed files (cloudy-enroll -keys)")
	flag.StringVar(&rc.NodesFile, "nodes", "", "file of enrolled nodes: one \"<node-id> <base64 public key>\" per line; node IDs are lowercase UUIDs")
	flag.DurationVar(&rc.Beat, "relay-beat", 0, "forward at most one heartbeat per node per this interval (default 60s)")
	flag.DurationVar(&rc.Poll, "relay-poll", 0, "poll the orchestrator at most once per node per this interval (default 30s)")
	var pc paidConfig
	flag.BoolVar(&pc.Enabled, "paid-jobs", false, "run paid jobs with test money (needs -orchestrator)")
	flag.StringVar(&pc.AdminAddr, "admin-addr", "127.0.0.1:8089", "loopback-only address for the operator's test-money route (with -paid-jobs)")
	flag.DurationVar(&pc.Every, "paid-every", 30*time.Second, "paid-jobs upkeep interval: retry unclear placements, close expired holds")
	flag.Parse()
	if pc.Enabled && rc.Orchestrator == "" {
		log.Fatalf("cloudyd: -paid-jobs needs -orchestrator")
	}

	srv, err := consumerapi.NewServerWithLimits(*platform, limits)
	if err != nil {
		log.Fatalf("cloudyd: constructing server: %v", err)
	}

	log.Printf("cloudyd: consumer JSON API (slices 1+2: members, techtree, market, drops, covenant, credit, disputes) listening on %s for platform %q; in-memory stores, member keys never touch this process (client-signed artifacts only); credit policy is escrow (spends 409 until the governed switch); checkpoints carry the single-witness stand-in label", *addr, *platform)
	handler := srv.Handler()
	if rc.Orchestrator != "" {
		ctx := context.Background()
		relay, auth, err := newRelay(ctx, rc)
		if err != nil {
			log.Fatalf("cloudyd: node relay: %v", err)
		}
		mux := http.NewServeMux()
		mux.Handle("/v0/", relay.Handler())
		if pc.Enabled {
			paid, err := newPaid(*platform, rc.Orchestrator, auth, relay, srv)
			if err != nil {
				log.Fatalf("cloudyd: paid jobs: %v", err)
			}
			if err := servePaidAdmin(ctx, pc.AdminAddr, paid); err != nil {
				log.Fatalf("cloudyd: paid-jobs admin: %v", err)
			}
			go paid.Maintain(ctx, pc.Every)
			mux.Handle("/paid/", paid.Handler())
			log.Printf("cloudyd: paid jobs on (TEST MONEY ONLY); operator test-money route on %s", pc.AdminAddr)
		}
		mux.Handle("/", handler)
		handler = mux
		log.Printf("cloudyd: relaying members' nodes to %s as operator %q (heartbeats rolled up)", rc.Orchestrator, rc.OperatorID)
	}
	if err := http.ListenAndServe(*addr, handler); err != nil {
		log.Fatalf("cloudyd: server exited: %v", err)
	}
}
