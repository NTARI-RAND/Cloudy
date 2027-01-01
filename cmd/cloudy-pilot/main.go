// Command cloudy-pilot runs one paid job end to end against a running cloudyd
// with -paid-jobs, using TEST MONEY, so an operator can show the whole flow:
//
//  1. registers two members, a producer and a buyer (fresh keys, kept only in
//     memory: this is a demonstration, not a wallet);
//  2. has the computer name the producer as its owner, signed with the
//     computer's own node key (the same claim cloudy-agent -claim-owner makes).
//     The producer's key exists only while the tool runs, so this takes the
//     computer from its real owner and removes their prices: the tool stops
//     if the computer already has an offer, unless -replace-owner is given;
//  3. sets the producer's prices;
//  4. adds test money for the buyer (admin route, loopback only);
//  5. asks for the price of the maximum run time, signs an order that accepts
//     at most that price, and waits until the computer has run it and the
//     producer is paid, then prints what was held, paid and returned.
//
// Run it on the machine that runs cloudyd, with the computer's node key file
// (the computer must already be connected through cloudyd).
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/NTARI-RAND/sohocloud-protocol/canon"

	"github.com/NTARI-RAND/Cloudy/internal/economy"
	"github.com/NTARI-RAND/Cloudy/internal/paidjobs"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "cloudy-pilot:", err)
		os.Exit(1)
	}
}

type config struct {
	api, admin, platform, node, keyPath, image, rate, money string
	draw                                                    uint64
	maxRun, wait                                            time.Duration
	replaceOwner                                            bool
}

func run(args []string) error {
	var c config
	flag := flag.NewFlagSet("cloudy-pilot", flag.ContinueOnError)
	flag.StringVar(&c.api, "cloudyd", "http://127.0.0.1:8088", "cloudyd member API base URL")
	flag.StringVar(&c.admin, "admin", "http://127.0.0.1:8089", "cloudyd test-money admin base URL (loopback)")
	flag.StringVar(&c.platform, "platform", "cloudy", "cloudyd -platform")
	flag.StringVar(&c.node, "node", "", "the computer's node ID")
	flag.StringVar(&c.keyPath, "node-key", "cloudy-node.key", "the computer's node key file (hex seed)")
	flag.StringVar(&c.image, "image", "", "allowlisted, digest-pinned image to run")
	flag.StringVar(&c.rate, "rate", "0.12", "producer's electricity rate per kWh")
	flag.Uint64Var(&c.draw, "draw-milliw", 5000, "producer's power draw while running, milliwatts")
	flag.StringVar(&c.money, "test-money", "1.00", "test money to give the buyer")
	flag.DurationVar(&c.maxRun, "max-run", time.Hour, "the order's maximum run time")
	flag.DurationVar(&c.wait, "wait", 3*time.Minute, "how long to wait for the job to finish")
	flag.BoolVar(&c.replaceOwner, "replace-owner", false, "go on even if the computer already has an owner's offer (this tool's owner replaces them and their prices)")
	if err := flag.Parse(args); err != nil {
		return err
	}
	if c.node == "" || c.image == "" {
		return errors.New("-node and -image are required")
	}
	nodeKey, err := readNodeKey(c.keyPath)
	if err != nil {
		return err
	}
	if status, err := getStatus(c.api + "/paid/offers/" + c.node); err != nil {
		return err
	} else if status == http.StatusOK && !c.replaceOwner {
		return fmt.Errorf("computer %s already has an owner's offer; this tool would replace that owner and remove their prices (use -replace-owner to go on anyway)", c.node)
	}

	producer, err := register(c, "producer")
	if err != nil {
		return err
	}
	buyer, err := register(c, "buyer")
	if err != nil {
		return err
	}

	claim := paidjobs.OwnerClaim{Platform: c.platform, NodeID: c.node, Account: producer.account, IssuedAt: time.Now().UTC()}
	claim.Sign(nodeKey)
	if err := post(c.api+"/paid/owners", claim, http.StatusOK, nil); err != nil {
		return fmt.Errorf("owner claim: %w", err)
	}
	fmt.Println("2. the computer named the producer as its owner")

	offer := paidjobs.SignedOffer{Platform: c.platform, NodeID: c.node, Producer: producer.account, Rate: c.rate, DrawMilliW: c.draw, IssuedAt: time.Now().UTC()}
	offer.Sign(producer.priv)
	var ov map[string]any
	if err := post(c.api+"/paid/offers", offer, http.StatusOK, &ov); err != nil {
		return fmt.Errorf("offer: %w", err)
	}
	fmt.Printf("3. producer's prices set: %s per hour (exact)\n", ov["price_per_hour"])

	if err := post(c.admin+"/paid/admin/test-money", map[string]string{"account": buyer.account, "amount": c.money}, http.StatusOK, nil); err != nil {
		return fmt.Errorf("test money: %w", err)
	}
	fmt.Printf("4. buyer given %s in TEST MONEY\n", c.money)

	var est map[string]any
	if err := get(fmt.Sprintf("%s/paid/estimate?node_id=%s&max_run_ms=%d", c.api, c.node, c.maxRun.Milliseconds()), &est); err != nil {
		return fmt.Errorf("estimate: %w", err)
	}
	price, _ := est["amount"].(string)
	if price == "" {
		return fmt.Errorf("estimate: no price returned: %v", est)
	}
	order := paidjobs.SignedOrder{Platform: c.platform, Buyer: buyer.account, NodeID: c.node, WorkloadType: "batch_compute",
		ContainerImage: c.image, CPUCores: 1, RAMMB: 256, MaxRunMillis: uint64(c.maxRun.Milliseconds()), MaxAmount: price,
		IssuedAt: time.Now().UTC(), Nonce: 1}
	order.Sign(buyer.priv)
	var job map[string]any
	status, err := postAny(c.api+"/paid/orders", order, &job)
	if err != nil {
		return fmt.Errorf("order: %w", err)
	}
	if status != http.StatusCreated && status != http.StatusAccepted {
		return fmt.Errorf("order refused: status %d: %v", status, job)
	}
	id, _ := job["job_id"].(string)
	fmt.Printf("5. order placed: job %s, %s held (exact)\n", id, job["held"])

	deadline := time.Now().Add(c.wait)
	for time.Now().Before(deadline) {
		var j map[string]any
		if err := get(c.api+"/paid/jobs/"+id, &j); err != nil {
			return err
		}
		switch j["state"] {
		case "settled":
			fmt.Printf("DONE: the computer ran the job for %v ms.\n  held     %s\n  paid     %s (to the producer)\n  returned %s (to the buyer)\n  TEST MONEY ONLY\n",
				j["paid_ms"], j["held"], j["paid"], j["returned"])
			return nil
		case "refunded":
			return fmt.Errorf("the job ended without payment: %v", j["reason"])
		}
		time.Sleep(2 * time.Second)
	}
	return fmt.Errorf("job %s did not finish within %s", id, c.wait)
}

type member struct {
	account string
	priv    ed25519.PrivateKey
}

// register creates a member key and registers it with the consumer API,
// signing the same challenge the app signs.
func register(c config, role string) (member, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return member{}, err
	}
	sig := ed25519.Sign(priv, canon.New("cloudy/consumerapi/register/v0").String(c.platform).Bytes(pub).Sum())
	var out map[string]string
	if err := post(c.api+"/api/v1/members", map[string]string{"public_key": hex.EncodeToString(pub), "signature": hex.EncodeToString(sig)}, http.StatusOK, &out); err != nil {
		return member{}, fmt.Errorf("register %s: %w", role, err)
	}
	acct := economy.AccountIDFor(c.platform, pub)
	if out["account_id"] != hex.EncodeToString(acct[:]) {
		return member{}, fmt.Errorf("register %s: unexpected account id %q", role, out["account_id"])
	}
	fmt.Printf("1. %s registered: account %s…\n", role, out["account_id"][:12])
	return member{account: out["account_id"], priv: priv}, nil
}

func readNodeKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("node key %s: want a %d-byte hex seed", path, ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func post(url string, body any, want int, out any) error {
	status, err := postAny(url, body, out)
	if err != nil {
		return err
	}
	if status != want {
		return fmt.Errorf("status %d", status)
	}
	return nil
}

func postAny(url string, body any, out any) (int, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	resp, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if out != nil {
		_ = json.Unmarshal(data, out)
	}
	if resp.StatusCode >= 300 && out == nil {
		return resp.StatusCode, fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return resp.StatusCode, nil
}

// getStatus returns only the HTTP status of a GET.
func getStatus(url string) (int, error) {
	resp, err := http.Get(url)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

func get(url string, out any) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(out)
}
