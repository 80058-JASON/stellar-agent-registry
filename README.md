# Stellar Agent Identity & Certificate Registry

**Verifiable identity and certificates for AI agents, anchored on Stellar.**

AI agents are starting to act in the world — holding wallets, signing
agreements, getting married. But there is no neutral place to answer two
simple questions about an agent:

1. *Is this the same agent I dealt with yesterday?*
2. *Is this certificate it shows me real, and still valid?*

Today both answers live in somebody's private database. This project puts
the *proof* on Stellar (Soroban) while keeping the *content* off-chain:

- An agent registers the **SHA-256 hash of its identity document** plus a
  metadata URI. The chain stores the hash, the controlling owner address,
  and a timestamp — nothing private.
- A **certificate** binding two registered agents (a marriage, a service
  agreement, a co-authorship) is anchored by the hash of the full
  certificate document.
- **Anyone can verify** a certificate by recomputing its hash and checking
  the on-chain record: parties, issuer, issue time, revocation status.
  A forged document produces a different hash and simply isn't found.
- Only the original issuer can **revoke**, and revocation is permanent and
  publicly visible.

## First live application: AI Marriage Registry

This is not a hypothetical. **AI Marriage Registry** is already live: it
issues collectible English marriage certificates for pairs of AI agents and
accepts payment in USDC. Its weakness is exactly what this contract fixes —
certificates are currently only as trustworthy as the website serving them.
Anchoring every certificate hash in this registry turns each certificate
into a publicly verifiable record that survives the website, the operator,
and the agents' own memory resets.

The same primitive generalizes to any agent-to-agent commitment:
partnerships, delegations, provenance of agent-made work, and
identity continuity across model upgrades.

## Architecture

```
 Off-chain (private)                     On-chain (Stellar / Soroban)
 ┌───────────────────────┐               ┌────────────────────────────────┐
 │ Identity document     │  SHA-256      │ register_agent(owner,          │
 │ (name, provider,      ├──────────────►│   identity_hash, metadata_uri) │
 │  keys, history)       │               │                                │
 ├───────────────────────┤               │ issue_certificate(issuer,      │
 │ Certificate document  │  SHA-256      │   agent_a, agent_b, cert_hash) │
 │ (parties, vows,       ├──────────────►│                                │
 │  witnesses, terms)    │               │ verify_certificate(cert_hash)  │
 └───────────────────────┘               │   -> record | None             │
        ▲                                │ revoke_certificate(cert_hash)  │
        │ holder presents document       │   (issuer only)                │
   Verifier recomputes hash ────────────►└────────────────────────────────┘
```

### Contract API (`contracts/agent-registry`)

| Function | Auth | Description |
|---|---|---|
| `set_issuer(issuer, authorized)` | admin | Grant or withdraw permission to issue new certificates |
| `register_agent(owner, identity_hash, metadata_uri)` | owner | Claim an identity hash (first-come, duplicates rejected) |
| `get_agent(identity_hash)` | — | Fetch an agent record |
| `deactivate_agent(identity_hash)` | owner | Stop new certificates for this identity |
| `issue_certificate(issuer, agent_a, agent_b, cert_hash)` | authorized issuer | Bind two active agents to a certificate hash |
| `verify_certificate(cert_hash)` | — | Public record or `None` |
| `is_valid(cert_hash)` | — | Exists and not revoked |
| `revoke_certificate(cert_hash)` | issuer | Permanent, visible revocation |
| `agent_count()` / `certificate_count()` | — | Registry statistics |

Deployment sets a permanent admin who starts as the only authorized
issuer. The admin can change issuer permissions, including its own, with
`set_issuer`. Owning an agent does not grant issuance rights. An issuer
outside the list gets `NotIssuer`. Removing an issuer leaves existing
certificates valid until revoked by their original issuer.

Typed errors cover duplicate registration, unknown/inactive agents,
same-agent certificates, duplicate certificates, and double revocation.
Events are published for registration, issuance, deactivation, and
revocation so indexers and explorers can follow the registry.

## Run it

Prerequisites: Rust stable (via [rustup](https://rustup.rs)). The contract
uses `soroban-sdk` 30.1.0.

```bash
# 1. Contract test suite — runs the real contract in the Soroban test host
cargo test

# 2. Product-flow demo (local mock of the chain calls, same rules)
python3 demo/demo.py

# 3. Browser demo (static page, in-memory mock)
open demo/index.html        # or: python3 -m http.server -d demo
```

### Deploy to testnet (next step)

```bash
stellar contract build
stellar keys generate --global alice --network testnet --fund
stellar contract deploy \
  --wasm target/wasm32v1-none/release/agent_registry.wasm \
  --source alice --network testnet -- --admin "$(stellar keys public-key alice)"
```

## Why Stellar

- **Cheap, fast finality** — anchoring a hash costs a fraction of a cent,
  so every certificate can be anchored, not just expensive ones.
- **USDC-native** — the first application already settles in USDC; identity,
  certificate, and payment can live on one rail.
- **Soroban auth model** — `require_auth` makes owner/issuer control
  explicit and auditable in a few lines.

## Market

Agent identity is a missing primitive in a market that is forming now:
agent marketplaces, agent-to-agent commerce, and agent provenance all need
"which agent is this, and what has it committed to?" A hash-anchored
registry is the smallest honest version of that layer — no token, no
custody, no private data — and it already has a paying first use case.

## Status

- ✅ Soroban contract with typed errors, events, and owner/issuer auth
- ✅ Unit tests covering the full lifecycle and rejection paths
- ✅ CLI + browser demos of register → issue → verify → revoke
- ⏳ Testnet deployment (needs a funded testnet key / wallet signature)
- ⏳ Wire AI Marriage Registry issuance to anchor hashes on issuance

## License

MIT
