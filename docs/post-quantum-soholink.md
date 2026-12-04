# Cloudy compatibility with SoHoLINK signing upgrades

Cloudy can use ML-DSA-65 for operator requests and verify ML-DSA-65 job
assignments from the configured coordinator. Operator and coordinator signing
can be upgraded separately. Ed25519 remains the default for both settings
until the operator changes them.

The review branch pins the tested protocol fork commit from
[sohocloud-protocol #22](https://github.com/NTARI-RAND/sohocloud-protocol/pull/22).
Replace the fork pin with the approved upstream module version before merging
or deploying. Build both projects with Go 1.27 or later. Review the downstream
[SoHoLINK rollout](https://github.com/NTARI-RAND/SoHoLINK/pull/38) before switching
live signing.

## Operator credentials

For a new operator, pass `-key-algorithm ml-dsa-65` to `cloudy-enroll` and use
`-gen-keys` to create seven fresh seeds in a restricted directory. For an
existing operator, use the current Ed25519 directory to sign the upgrade and
a separate directory for the replacement keys:

```sh
cloudy-enroll -portal "$PORTAL_URL" -slug "$OPERATOR_ID" \
  -coordinator-id "$COORDINATOR_ID" -upgrade-from "$ED25519_KEYS" \
  -keys "$MLDSA65_KEYS" -key-algorithm ml-dsa-65 -gen-keys
```

After SoHoLINK confirms activation, point `cloudyd` at the replacement
directory with `-operator-keys "$MLDSA65_KEYS" -operator-key-algorithm ml-dsa-65`.
Coordinate the change together to minimize interruption. If a failed
attempt already generated the replacement seeds, keep that directory and
omit `-gen-keys` on retry. If the response is lost during activation,
verify which suite is active before retrying or starting the relay.

Both suites use 32-byte seeds. Select the suite explicitly when loading a
directory and never reuse the old seeds as the replacements. Cloudy refuses
to authorize an upgrade that reuses any legacy seed. ML-DSA-65 requests
carry two detached signature headers. Verify the proxy's header limits
before the switch.

## Coordinator assignments

Provide each agent with the trusted new coordinator public key before the
coordinator starts signing ML-DSA-65 assignments. Switch the agent with
`-coordinator-key-algorithm ml-dsa-65 -coordinator-key "$COORDINATOR_PUBLIC_KEY_HEX"`.
With that suite selected, the key is mandatory and Ed25519 assignments
fail verification. Coordinate the switch with SoHoLINK's fee and assignment
signer. Cloudy's existing node-to-relay credentials and node message
signatures continue to use Ed25519.

Cloudy's member and account IDs, balances, reputation, checkpoints, and
witness receipts are outside this compatibility change.
