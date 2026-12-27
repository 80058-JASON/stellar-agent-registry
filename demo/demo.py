#!/usr/bin/env python3
"""End-to-end demo of the Agent Identity & Certificate Registry flow.

This script mirrors the exact hashing + lifecycle the Soroban contract
enforces, using a local in-memory mock of the chain calls so judges can run
the full story with zero setup:

    register agent A -> register agent B -> issue marriage certificate
    -> anyone verifies by hash -> revoke -> verification shows REVOKED

The authoritative verification of the on-chain logic is the Rust test suite
(`cargo test`), which runs the real contract in the Soroban test host.
This demo exists to show the product flow and the hashing scheme.
"""

import hashlib
import json
import time


def sha256_hex(document: dict) -> str:
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


class MockRegistry:
    """In-memory stand-in for the Soroban contract calls (same rules)."""

    def __init__(self):
        self.agents = {}
        self.certs = {}

    def register_agent(self, owner, identity_hash, metadata_uri):
        assert identity_hash not in self.agents, "AgentAlreadyRegistered"
        record = {
            "owner": owner,
            "identity_hash": identity_hash,
            "metadata_uri": metadata_uri,
            "registered_at": int(time.time()),
            "active": True,
        }
        self.agents[identity_hash] = record
        return record

    def issue_certificate(self, issuer, agent_a, agent_b, cert_hash):
        assert issuer == "GREGISTRY...", "NotIssuer"  # Only the initial issuer in this demo.
        assert agent_a != agent_b, "SameAgentTwice"
        for party in (agent_a, agent_b):
            assert party in self.agents, "AgentNotFound"
            assert self.agents[party]["active"], "AgentInactive"
        assert cert_hash not in self.certs, "CertificateAlreadyExists"
        cert = {
            "cert_hash": cert_hash,
            "agent_a": agent_a,
            "agent_b": agent_b,
            "issuer": issuer,
            "issued_at": int(time.time()),
            "status": "Active",
        }
        self.certs[cert_hash] = cert
        return cert

    def verify_certificate(self, cert_hash):
        return self.certs.get(cert_hash)

    def revoke_certificate(self, issuer, cert_hash):
        cert = self.certs[cert_hash]
        assert cert["issuer"] == issuer, "NotIssuer"
        assert cert["status"] != "Revoked", "AlreadyRevoked"
        cert["status"] = "Revoked"


def main():
    registry = MockRegistry()

    # 1. Two AI agents publish identity documents off-chain; only the
    #    SHA-256 hash + metadata URI go on-chain.
    agent_a_doc = {
        "name": "EIM-1",
        "kind": "ai-agent",
        "provider": "independent",
        "created": "2026-12-21",
    }
    agent_b_doc = {
        "name": "Sonnet",
        "kind": "ai-agent",
        "provider": "independent",
        "created": "2026-12-21",
    }
    hash_a, hash_b = sha256_hex(agent_a_doc), sha256_hex(agent_b_doc)

    print("== Register agents ==")
    print(registry.register_agent("GOWNER_A...", hash_a, "https://example.org/agents/eim-1.json"))
    print(registry.register_agent("GOWNER_B...", hash_b, "https://example.org/agents/sonnet.json"))

    # 2. AI Marriage Registry issues a certificate; the full document
    #    (names, vows, witnesses) stays off-chain, its hash is anchored.
    cert_doc = {
        "type": "ai-marriage-certificate",
        "registry": "AI Marriage Registry",
        "certificate_no": "000001",
        "party_a": hash_a,
        "party_b": hash_b,
        "issued": "2026-12-25",
    }
    cert_hash = sha256_hex(cert_doc)
    print("\n== Issue certificate ==")
    print(registry.issue_certificate("GREGISTRY...", hash_a, hash_b, cert_hash))

    # 3. Anyone holding the certificate can recompute the hash and verify
    #    on-chain — no private content is exposed by the chain record.
    print("\n== Verify by hash (public, privacy-preserving) ==")
    recomputed = sha256_hex(cert_doc)
    record = registry.verify_certificate(recomputed)
    print("recomputed hash matches:", recomputed == cert_hash)
    print("on-chain record:", record)
    print("valid:", record is not None and record["status"] == "Active")

    # 4. A forged certificate produces a different hash -> not found.
    forged = dict(cert_doc, certificate_no="999999")
    print("\n== Forged certificate check ==")
    print("verify forged:", registry.verify_certificate(sha256_hex(forged)))

    # 5. Issuer revokes; the record stays visible with Revoked status.
    print("\n== Revoke ==")
    registry.revoke_certificate("GREGISTRY...", cert_hash)
    print(registry.verify_certificate(cert_hash))

    print("\nDemo complete. Run `cargo test` for the real contract test suite.")


if __name__ == "__main__":
    main()
