# V2 Policy-Gated Local Node Startup

The new `mg_chain_policy_gated_node_startup_v2.py` coordinator is a
fail-closed lifecycle seam for the loopback-only peer runtime.

Before calling `runtime.start(host, port)`, it requires a caller-supplied
policy-aware recovery verifier. The verifier must independently authenticate
the policy-head pin and verification keys, verify the full governed policy
history and approvals, and complete the existing authenticated V2 checkpoint
recovery check. The coordinator accepts only explicit read-only evidence:
policy and governance verification succeeded, no policy or validator set was
activated, and no finality or rollback-resistance claim was made.

If the verifier is absent, raises, returns malformed/incomplete evidence, or
the listener cannot bind, startup fails closed. Tests assert the verifier
finishes before bind and that every rejected evidence case leaves the listener
unstarted.

## Integration boundary

This is a tested startup coordinator, not yet wired into
`run_local_node.py`. The current runner has no configured authenticated
checkpoint provider, chain-store recovery inputs, or independently provisioned
policy trust bundle. Automatically fabricating those inputs or reading the
trusted policy head from the same local SQLite database would defeat the trust
model. The next integration step requires an independently provisioned
configuration/provider adapter.

The runtime remains loopback-only. This change does not activate validators,
start consensus, establish finality, provide SQLite anti-rollback protection,
or enable a public network.
