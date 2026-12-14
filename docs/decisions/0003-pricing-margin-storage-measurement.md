# 0003 — Pricing detail: margin, storage, and exact measurement

- **Status:** Accepted, 2026-12-07, as a bootstrap act (bylaws §16.1)
- **Amended:** 2026-12-11 (#51): compute counted in milliseconds; margin may be negative, down to −100%; usage rounding named.
- **Decided by:** Jodson Graves (President) and Calvin Secrest (Vice President), NTARI, for the founder board, which exercises the powers of the membership during bootstrap (§16.1)
- **Amends:** [0002](0002-pricing-fees-and-member-privacy.md), section "How work is priced". Everything else in 0002 stands.
- **Applies to:** Cloudy (and every frontend), SoHoLINK (and every orchestrator), sohocloud-protocol's fee terms
- **Revisit:** a bootstrap act stays valid and stays open to the membership under bylaws §2.3, like any other decision

## Context

Decision 0002 priced work as the producer's electricity rate × the computer's power draw while running × run time. Three things were left out: what the producer earns above their power cost, how storage is priced, and how small amounts are measured without being rounded away. Planning paid jobs for January 2027 needs all three.

## Decision

### The producer sets a margin

Every price is the producer's power cost plus a **margin**: a percentage of that power cost, chosen by the producer. A margin of 0% sells at cost. The margin may be negative: a producer may sell below cost. It cannot be lower than −100%, which is free.

Like the rate and the power draw, the margin is stated by the producer and not checked. Buyers see it before they buy and can go elsewhere; the covenant answers a producer who misstates (0002, "How work is priced").

### Compute

**Compute price = electricity rate × power draw while running × run time × (1 + margin).**

This is 0002's formula with the margin added.

### Storage

Stored data draws power for as long as it is held, so storage is priced by time held rather than time run:

**Storage price = electricity rate × the drive's power draw × (space used ÷ drive capacity) × time held × (1 + margin).**

- The producer states the drive's power draw and its capacity, the same way they state the rate. Nothing checks them.
- **Space used** is the space the data actually takes on the drive: its size rounded up to the drive's block size (usually 4 KB). A 1-byte file takes a whole block, so it is charged as one.

Example: a drive that draws 5 watts and holds 1 TB stores 100 GB for a member, so 10% of the space, or 0.5 watts. A month is about 730 hours, so that is 0.365 kWh. At 12¢ per kWh the power cost is about 4.4¢ a month, before the producer's margin.

### Exact measurement

Small amounts must add up correctly, not round to zero:

- **Usage is counted in whole numbers at fine grain:**
  - **Compute** in milliseconds of run time, so a 0.4-second job counts as 400 ms. Any fraction of a millisecond rounds up to the next whole millisecond.
  - **Storage** in bytes of space used (the size rounded up to the block, as above) × seconds held. Time held rounds up to the next whole second, the same way space rounds up to a block. Storage can be shown to people in KB, MB or GB, but is measured in bytes.
- **Usage is added up exactly**, and turned into money only when payment happens (when a trade settles).
- **Money is rounded once, at payment**, to the smallest unit of the settlement (for escrow in dollars, the cent). No money amount is rounded before that; the only rounding before payment is the usage rounding named above (space to the block, compute time to the millisecond, storage time to the second).

### Regional rates

NTARI collects published regional electricity rates (for example the LG&E and KU tariffs, https://lge-ku.com/regulatory/rates-and-tariffs) and offers a calculator for estimates. This helps producers state their rate and buyers compare prices. It is a help, not a check: the price uses the rate the producer states.

## Consequences

- **sohocloud-protocol:** the fee-terms change named in 0002 ("SPEC first, then a version bump") is approved to start (President, 2026-12-07). The protocol keeps member-economy terms out of the wire, so that change decides separately which, if any, of these price inputs travel on it. Prices between members are settled by their frontend either way (0002).
- **SoHoLINK:** places jobs on operator-registered computers (slice 2) and records no usage or money for them. Cloudy measures run time in milliseconds from the computer's signed report, which its relay forwards, and storage in byte-seconds. SoHoLINK still holds no member money (0002).
- **Cloudy:** shows each producer's stated rate, power draw and margin before a buyer commits; adds up usage exactly and settles each trade itself, rounding only at payment.

## Not decided

- When a long-running storage trade settles: monthly, or at another interval.
- The rounding rule at payment (nearest cent, or always down).
- Whether there is a minimum charge per trade.
- Whether network transfer (bandwidth) is priced, and how.
- The transport fee's size, basis and unit (still open from 0002; not needed until cross-network trades, which wait for the public chain).
