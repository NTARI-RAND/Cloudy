# Conformance — Janus-Facing Architecture

The repo's self-description in the architecture's own terms, stated **before** anything product-specific, per the architecture's ordering rule. Every conformance claim is bound to the mechanism and check that enforces it, or it is labeled a stand-in or stub. Unbound prose is marketing.

The architecture is **Janus-Facing Architecture (JFA)** — NTARI's unified architecture document, free documentation under the project's AGPL-3.0 commons.

## Role declaration

Cloudy is a **front end** of a JFA substrate — the member-facing application — and the home of the **member-economy layers** the substrate coordination protocol deliberately does not define: the per-operator dialog record, the reputation covenant, and member-issued credit. Members exist here and only here; the coordination wire below this repo knows no persons. Cloudy is a standalone, forkable product: it speaks the published protocol and any conformant coordinator can serve it.

| This repo's term | Architecture role |
|---|---|
| `internal/record` | the **per-operator dialog ledger** — append-only, dialog-sealed, witnessed |
| `internal/covenant` | the **assessment scale** implementation (member reputation as covenant) |
| `internal/economy` | **member-issued credit** (the member economy) |
| `internal/coord` | consumption of the substrate **coordination protocol** |
| `internal/enroll` | **frontend-as-operator enrollment** with a coordinator (apply → keys → verify → conformance → active) |
| Member | a person, platform-scoped; PII stays member-local and erasable |

## Invariants and their bindings — as of `main`

Statuses are stated per the architecture's honesty rule. Built member-layer work beyond this exists in the open PR stack and updates this table as it lands.

| Invariant (architecture) | Status on main | Mechanism / check |
|---|---|---|
| Record is **append-only**; corrections are new entries | **Built** | `internal/record`: Store/Log expose Append only — update and delete are absent verbs; package doc states the structural rules; tests |
| Record is **dialog-sealed** — what two members agreed, not what one asserts | **Built** | Dual-seal verification over canonical bytes; self-dialog rejected at construction |
| **No PII in the commons**; narrative stays member-local and erasable | **Built** | Commons types carry hashes, keys, and instants only; erasable content lives in a type-disjoint member-local store |
| **Witnessing** with structural independence; a single-witness deployment is a labeled stand-in | **Built (stand-in)** | Witness countersignatures with pairwise-independence verification; the StandIn label is computed, not asserted |
| Covenant: **never average**; full distribution; symmetric; gates whether-never-how-much | **Built, except the trust gate** | `internal/covenant`: full distribution per relation, never averaged (`TestInvariant_L8_NoScalarAggregation`); No Trust requires a justifying comment hash; answers annotate, never erase (`TestAnswersCloseTheSymmetryBreach`). "Never how much" holds: the credit limit is never derived from standing (`TestInvariant_L9_OperatorSetUniformLimit`). **Not yet wired:** "gates whether" — no spend path consults standing before admitting a trust-based trade |
| Economy: balances a **deterministic function of the sealed record**; zero-sum; escrow-first; earned-never-bought | **Built** | `internal/economy`: replay re-derives every balance (`TestOpenReplaysHistory`, `TestOpenDetectsTamper`); zero-sum (`TestInvariant_L1_ZeroSumBalance`); escrow-first, one governed switch (`TestPostRejectedInEscrowMode`, `TestModeSwitchIsOneRecord`); earned never bought (`TestInvariant_L2_EarnedNeverBought`); sovereign unit (`TestInvariant_L3_SovereignUnits`); one operator-set limit (`TestInvariant_L9_OperatorSetUniformLimit`) |
| **Single participant identity** — one member, simultaneously contributor and consumer | Design-binding | No producer/consumer split exists in any schema or type; binds every member surface as it lands |
| **Forkability** | Built | Consumes the coordination protocol at a published version tag; no coordinator is privileged |

## JFA registry bindings

Tests that bind an ID from the Janus invariant registry (`jfa-conformance-suite.py` in NTARI-RAND/Janus) are named `TestInvariant_<ID>_<Name>`, with any `-` in the ID written `_` (so `REC-six-holders` becomes `TestInvariant_REC_six_holders_…`). `go test -run TestInvariant_ -v ./...` lists every binding and its result.

| Registry ID | Test | What it adds beyond the package's existing tests |
|---|---|---|
| **REC-witness-minimum** — fewer than two independent witnesses forces the unfederated label | `internal/record` `TestInvariant_REC_witness_minimum_UnfederatedLabel` | The label is computed: it stays on for zero or one witness, and when the "second" is the operator, the same witness twice, a forged signature, or a cosignature of another checkpoint; it drops only for two verified, operator-independent witnesses. Every served struct with `countersignatures` also carries a `stand_in` bool, set from a `StandIn(…)` call, never a constant. Named exception: the relay's `BundleMsg`, which by design leaves counting to readers |
| **COV-adjudicators** — adjudication conduct ratable by the parties to the adjudication | `internal/consumerapi` `TestInvariant_COV_adjudicators_PartiesRateTheAdjudicator` | Both complainant and respondent can rate the operator's conduct; a stranger, a non-party trader, a party on an unclaimed exchange, and the operator itself cannot; the relation rates only the adjudicator; ratings form their own distribution, never pooled into trade; only the operator answers. **Residual:** the cross-platform half (witnesses rated as adjudicators) awaits witness-layer adjudication, which is not built |
| **COV-operators-adjudicate** — platform operators adjudicate | `internal/dispute` `TestInvariant_COV_operators_adjudicate_OperatorRulesOnItsPlatform` | Only a threshold of the platform Charter's adjudicators resolves a case — never a party, both parties, a witness, or a stranger; rulings are bound to their platform; the Registry API is pinned and `StateResolved` is set in exactly one place; a withdrawal is the complainant's alone and carries no finding. Out of scope, named: barring a rostered adjudicator from its own case is COV-operator-dispute-witnesses (instrument-bound) and is not enforced here |
| **SUB-no-inbound-requirement** — a node contributes without open inbound ports or a static address (node side; the wire is bound in sohocloud-protocol) | `cmd/cloudy-agent` `TestInvariant_SUB_no_inbound_requirement_AgentNeverListens` | No file in the agent or any Cloudy package it imports opens or serves on a listening socket (Listen*, ListenAndServe*, FileListener, FilePacketConn, a networking package's Serve), and none dot-imports a networking package; the agent → coordinator loop lists, heartbeats, polls, runs, reports and declines over the reference HTTP+JSON wire, every call made by the node. **Residual:** a real NAT/CGNAT path is a Phase 2 multi-node test |
| **L1** — each exchange moves two balances netting to zero | `internal/economy` `TestInvariant_L1_ZeroSumBalance` | Concurrent payers across two ledgers sharing one store; per-record netting; replay reproduces every balance |
| **L2** — earned never bought, never redeemable for fiat | `internal/economy` `TestInvariant_L2_EarnedNeverBought` | The ledger API, record union, and every record field are pinned to allowlists; the ledger imports only the standard library and canon; no buy/redeem/cash-out/payout verb or route exists in the module, and no function both touches the fiat rail and builds a spend; at runtime escrow holds no credit and a balance rises only by a payer-signed spend |
| **L3** — sovereign units, no conversion | `internal/economy` `TestInvariant_L3_SovereignUnits` | One key yields unlinkable accounts per platform; a spend signed for one platform never posts on, or re-points to, another, and a foreign spend in a store makes it refuse to open; platform identity lives in no governed field; no conversion, rate, peg, or bridge surface exists |
| **L6** — no update-in-place, no delete; dismissal is annotation | `internal/record` `TestInvariant_L6_AppendOnly` (dismissal half: `internal/covenant` `TestAnswersCloseTheSymmetryBreach`) | A correction appends and leaves the corrected entry and all earlier proofs intact; an in-place rewrite done directly on storage fails consistency against a checkpoint taken before it; a module-wide source scan finds no update or delete verb on any append-only type — tracked by name (Store/Log/Ledger/Book) or by an "append-only" doc comment, with `market.Catalog` and `techtree.Tree` pinned so they cannot drop out of scope |
| **L7** — commons holds hashes, types, timestamps, references only | `internal/record` `TestInvariant_L7_CommonsSchema` | Every commons type, field by field, admits only byte arrays, unsigned integers, `time.Time`, and `[]byte` fields named in an explicit allowlist of ed25519 keys and signatures — no string, map, interface, float, or unlisted `[]byte`; every allowlisted field, padded with a memo, fails verification against a passing unpadded control and never enters a log |
| **L8** — full distribution carried; no scalar score anywhere | `internal/covenant` `TestInvariant_L8_NoScalarAggregation` | Two members with equal means and different shapes stay distinguishable; a module-wide source scan for score-named or float-returning exported functions, score-like JSON tags, and float fields in reputation packages |
| **L9** — one uniform limit, set by the operator, never from reputation | `internal/economy` `TestInvariant_L9_OperatorSetUniformLimit` | Policy carries exactly one limit and nothing per-account; members and operator-held keys hit the same floor before and after a change; only the Genesis stewards' quorum moves it; the ledger cannot import the covenant and no function that sets the limit reads standing (residual named: a limit computed from standing in a separate helper is not seen by the per-function scan) |

## Stand-ins and open residuals

- **Single-witness StandIn.** Every witnessed checkpoint today has fewer than two independent witnesses; the record layer computes and reports this label structurally. Live federation is the architecture's open problem 2 — the keystone build.
- **Covenant trust gate not yet wired.** Covenant and economy are built on main and bound to registry tests (see above). The one open half is the covenant's "gates whether": no spend path yet consults a member's standing before admitting a trade on trust. "Never how much" is enforced; "whether" is a named gap, not a claim.
- **Record domain-tag rename** (product naming) is pending and must land **before any durable persistence** — retagging after durable logs exist would be a rewrite.
- **Named record residuals** (steganographic floor, timestamp covert channel, witness amnesia, liveness gap) are documented in the record package doc rather than pretended away.
- **Contributor node — Executor seam built; runtime implementations pending.** `internal/contribute` fixes the node-contribution contract (Executor / ServiceExecutor / Registry / NodeContract) with two invariants enforced by tests: a scavenged node accepts only preemptible executors (owner-never-interrupted), and a Service workload requires pinned placement. `cmd/cloudy-agent` runs it end to end with a **real** Storage executor (opaque sealed shards + the `internal/storage` proof-of-possession) and **placeholder** Compute/Service executors. The **agent → coordinator loop is built** (`cmd/cloudy-agent/loop.go`, run with `-coordinator`): it lists the node, heartbeats, polls, runs accepted work through the seam, and reports or declines every assignment exactly once, all signed with the node's ed25519 key (`-node-key`, created mode 0600); assignments are verified against the coordinator's key (`-coordinator-key`) and a forged one is declined, never run; opt-out is enforced locally (SPEC §5.1); a scavenged node re-lists as offering nothing when its owner returns. Per [decision 0001](docs/decisions/0001-node-connects-through-its-frontend.md) the agent talks to its frontend: **the node relay is built** (`internal/noderelay`, served on cloudyd's `/v0` routes with `-orchestrator`). Each agent request carries a node request signature (fresh, never replayed, bound to the node the call names); only enrolled nodes are relayed; every node message is verified and forwarded unchanged under the frontend's operator credential, so its signature still verifies at the orchestrator; heartbeats reach the orchestrator at most once a minute per node and polls at most once every 30 seconds; each node is registered with the orchestrator through the operator (SoHoLINK `POST /operators/nodes`), which records it as this operator's node with no person attached and enrolls its key in the same step. A node is named by a random UUID the agent creates on its first run and keeps (`-node-id-file`); it names the machine and nothing else, and a node ID that is not a lowercase UUID is refused before it leaves Cloudy (`TestResolveNodeID`, `TestReadNodes`, `TestEnrollViaOrchestrator_StatusesAndIDCheck`). The direct SPIFFE route stays available. Requires SoHoLINK with operator registration (SoHoLINK PR #32, merged; main `b2d24a0` or later); against an older one, enrollment fails closed and cloudyd refuses to start with nodes listed. Nodes enrolled under SoHoLINK's older participant flow (`POST /nodes/pubkey`) are not converted: the orchestrator refuses them as owned by someone else, and they must be left out of `-nodes`. **Named gaps:** SoHoLINK gives operator-registered nodes no jobs yet (its slice 2), the remaining gap on this path; after an orchestrator restart a node stays offline there until its agent restarts (issue #41); one node that fails to register stops all of cloudyd at startup, consumer API included (issue #42); there is no node deregistration, and the agent's ID and key files live in the folder it starts from, so starting elsewhere strands the old registration (issue #43); on Windows the agent does not check its key file's access (ACL), only Unix permission bits are checked; cloudyd's enrolled nodes come from a file (`-nodes`) and live in memory, a stand-in for member-driven enrollment; with the roll-up, the orchestrator's view of a node can lag by up to one roll-up window. The pinned protocol (v0.4.0) includes storage message definitions. The agent retains its existing storage executor and continues to accept or decline storage work locally, without advertising storage opt-in. The heavy runtime port from the coordinator's transitional `internal/agent` — Docker executor, gopsutil hardware sampling, opt-out/allowlist/printers — lands *behind* the executor seam without changing the loop.
- **Paid jobs: core built, not yet wired (decisions 0002, 0003). Test money only.** `internal/paidjobs` runs one paid compute job inside Cloudy's network: a producer offers a computer at their stated prices (kept in Cloudy, never sent to the coordinator); a buyer orders a job with a maximum run time; the maximum is priced with `internal/pricing` and held in `internal/escrow`; Cloudy picks the job ID, records the job, then places it with SoHoLINK `POST /operators/jobs` (job ID, computer and work only, no buyer or price) on a context the buyer cannot cancel; the relay asks Cloudy before each hand-off to the computer (`Relay.OnHandOff`); when the computer's signed report passes through the relay (`Relay.OnReport`, called only after the signature verifies and the coordinator accepts it), the run length is priced exactly in milliseconds, the producer is paid and the rest returned. `Service.Attach` sets all three relay hooks at once. The buyer never pays more than the hold, and a new offer never changes the price of a job already ordered. **Placement has two outcomes:** placed (a 200/201, or the relay handed the job out, which proves SoHoLINK saved it) or canceled (a 4xx on the first attempt; `MaxPlaceAttempts` failed attempts, default 5, where a 4xx on a retry counts as a failed attempt, not a refusal; or not handed out within `HandOffLimit` of the order, default 1 hour). A canceled job's hold is returned and the cancel holds inside Cloudy: from then on the relay never hands the job out, even if SoHoLINK offers it; the "not handed out yet" check and the cancel take one lock, so a job is never both. A report for a job still "placing" settles it. **Time limits:** before hand-off, the order plus `HandOffLimit` (then canceled); after hand-off, the hand-off plus the maximum run time plus `HoldGrace` (default 1 hour), after which the whole hold returns to the buyer. **Run length:** the producer states the rate and draw (unchecked, 0002), not the length: Cloudy pays the shorter of the stated finish minus the stated start (the computer's clock) and the report's arrival minus the hand-off, or the order if there was no hand-off (Cloudy's clock). Each length uses one clock, so a computer clock off by up to the relay's 2-minute window does not change the pay, and a backdated report is still cut; a negative length counts as zero. Check: `TestPaidJob_*` (incl. `BackdatedReportIsCut`, `FastComputerClockStillPaid`, `FinishBeforeStartClosesAtZero`, `ReportWhilePlacementUnknown`), `TestRetry_409KeepsHoldAndReportPays`, `TestRetry_CanceledAfterLastAttemptNeverHandedOut`, `TestCancelAndHandOffNeverBoth`, `TestExpireHolds_TwoLimits`, `TestExpireHolds_LateHandOffStillPaid`, `TestPlaceOrder_RefusedVersusUnknown`, `TestPlaceOrder_BuyerCannotCancelPlacement`, `TestPlaceOrder_Refusals`, `TestOffer_ChangeIsNotRetroactive`, `TestAttach_SetsAllHooksAndReportsErrors`, `TestPlaceViaOrchestrator`, `TestOnReport_AfterVerifiedAcceptedReportsOnly`, `TestOnReport_CarriesRelayTimes`, `TestOnHandOff_RefusedJobNeverHandedOut`, escrow `TestHoldSettle_PaysOwedAndReturnsRest`, `TestSettle_CappedAtHold`, `TestConcurrentUse_Conserves`. **Stand-ins:** escrow moves test money seeded by the operator (`SeedTestBalance`), never bought, never paid out, until counsel answers whether holding members' real dollars needs an escrow licence; escrow and member credit stay separate packages with no import between them (the economy-layer wall). Ledger and jobs are in memory. A failed job (non-zero exit) is not charged, a pilot policy open to change; a declined job returns the whole hold (`Relay.OnDecline`), since SoHoLINK fails a declined operator job instead of moving it. **Gaps, named:** (1) the maximum run time is not sent to the coordinator or the computer, so a job that runs past it is paid only up to the hold, and one that runs past hand-off + maximum + grace is not paid; (2) a computer can hold its report back: finish in one second, wait, then state a late finish, up to the whole hold; Cloudy cannot see this; (3) SoHoLINK on main does not yet accept the job ID, so today it answers 400 and Cloudy treats that as a refusal (no money lost, no job runs) until the SoHoLINK `job_id` follow-up to SoHoLINK#39 merges; (4) `SetOffer` does not check that the producer owns the computer; that check is required before wiring. Not yet wired into cloudyd or the member API.
- **Operator enrollment driver — built and live-verified.** `internal/enroll` + `cmd/cloudy-enroll` drive a coordinator's operator onboarding lifecycle end to end (apply → register the 7-key set → email verification → conformance suites A/B → automatic activation), reusing `internal/opcred` for key custody and for computing conformance answers through the real protocol canon. Suite C is graded coordinator-side and needs no operator response, so there is no suite-C step. The client is deliberately separate from `internal/coord`: enrollment is plain JSON on the coordinator's **portal** surface, not the `/v0` node-side wire. The out-of-band email code is supplied via an injected `CodeSource`. Verified against a live SoHoLINK coordinator — the enrolled operator reached `active` and its credential then authenticated on `/v0`.

## Dependency declaration

Consumes `sohocloud-protocol` at a published version tag — nothing else from the stack. The member layers reference sealed exchanges by opaque leaf ID, by value, never by importing record types into other layers; conversion happens only at the composition root.

## Protocol v0.4.0 migration

Cloudy pins the published sohocloud-protocol **v0.4.0** tag. Both `internal/coord.Dial` and
`DialAsOperator` inherit SPEC §7.1 complete-document response decoding.
`TestCoordinatorResponseFraming` exercises both constructors: JSON whitespace
remains valid, while a second value in jobs or fee responses fails.
The upgraded protocol also rejects zero or out-of-range signed timestamps.
The local success-body byte budget remains zero (unbounded); this migration
chooses no deployment-wide limit. The response-limit patch preserves current protocol-main signing bytes;
this upgrade does not preserve v0.1.0 wire compatibility. Checksums come from
the published module, and local checks run without a Go workspace or `replace`.
Hosted checks include DCO, Go build/vet/test, and CodeQL.

### Mixed-version release gate

Before this migration, Cloudy and SoHoLINK pinned **v0.1.0**. Intervening protocol
releases added GPUs, committed storage, and storage opt-in to listing canonical
bytes and GPU requirements to assignment canonical bytes under their existing
`v0` domains. Even empty new fields change signatures. Old/new peers cannot be
assumed to exchange valid listings or assignments; signed-fee round trips alone
do not prove upgrade safety.

Before deployment, agree and test a coordinated agent, frontend/relay, and
coordinator upgrade. Do not silently reinterpret stored signatures or adopt a
migration policy in this dependency PR. The protocol migration fixture records
valid v0.1.0 signatures that v0.4.0 rejects; current regression
suites exercise peers using the same version. A mixed-version deployment remains
blocked until its migration procedure is agreed and verified.

## Product-specific notes (last, per the ordering rule)

Cloudy ships as a standalone consumer product (its own member API and app surfaces, in review). SoHoLINK is the reference coordinator it speaks to; any conformant coordinator may replace it.

The public claim export (`GET /api/v1/claims/{id}/export`) returns the complete
existing signed Technology Tree claim, including hashes, nonce, signature and
an exact decimal-string nanosecond instant. It has no narrative fields and
reads no Locker content. Bindings: `internal/consumerapi/claim_export.go` and
`TestClaimExportVerifiesOfflineWithoutNarrative`, which reconstructs the
artifact from the downloaded bytes, verifies its signature/ID and rejects
signed-field tampering. The existing summary response remains unchanged.
This proves signed authorship, not truth or independent witnessing; the
Technology Tree remains its documented unwitnessed single-writer stand-in.
See `docs/signed-claim-export.md` for the format and verification boundaries.

Public hardware-offer browsing supports exact maker-key and signed accepted-rail
filters, plus opt-in bounded append-order pages. Repeated rails match any selected
rail; category and maker filters combine with that selection. Maker keys are
the existing platform member keys. These are structural discovery controls:
credit acceptance does not switch the economy out of escrow or authorize a
credit spend. No narrative, scoring, promotion or settlement authority is added.
Bindings: `internal/market/browse.go`, `internal/consumerapi/market_query.go`, and
`TestMarketplaceBrowseFilters`, `TestMarketplaceBrowsePagesAcrossSalesAndAppends`,
`TestMarketplaceBrowseRejectsMalformedFilters`,
`TestMarketplaceBrowseLegacyAndEmptyCategory`, `TestMarketplaceBrowsePageBounds`,
and `TestMarketplaceBrowseRejectsCursorFromPreviousInstance`. Continuation tokens
bind append positions to the running instance's log ID; stale tokens return 400.
Pages avoid full-log/category/sales-history copies, but sparse filters can scan
the remaining catalogue. Existing unpaged reads remain unbounded; in-memory,
single-writer and witnessing limitations remain unchanged. See
`docs/marketplace-browse.md` for query syntax and compatibility limits.
