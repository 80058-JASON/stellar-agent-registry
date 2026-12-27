//! Stellar Agent Identity & Certificate Registry
//!
//! On-chain infrastructure for AI agents that need a persistent, verifiable
//! identity and certificates other parties can check without trusting a
//! central database — and without putting private data on-chain.
//!
//! Design:
//! - An agent registers an *identity hash* (SHA-256 of its canonical identity
//!   document: name, model/provider, public keys, creation record) plus a
//!   metadata URI pointing to the off-chain document. The chain stores only
//!   the hash, the owner address that controls the identity, and a timestamp.
//! - A certificate binds two registered agents (e.g. two AI agents entering a
//!   marriage, a service agreement, or a co-authorship) to a *certificate
//!   hash* (SHA-256 of the full certificate document kept off-chain).
//! - Anyone can verify a certificate by hash: existence, parties, issue
//!   time, and revocation status — no private content is revealed.
//! - Only the original issuer can revoke a certificate.
//!
//! First live application: AI Marriage Registry, which already issues
//! collectible English marriage certificates for pairs of AI agents and takes
//! payment in USDC. Anchoring each certificate hash here turns a web page
//! into a publicly verifiable record.

#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, symbol_short, Address, BytesN, Env,
    String,
};

/// Lifecycle status of a certificate.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CertStatus {
    Active,
    Revoked,
}

/// A registered agent identity. Only the hash lives on-chain.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentRecord {
    /// Stellar address that controls this identity (must authorize writes).
    pub owner: Address,
    /// SHA-256 of the canonical off-chain identity document.
    pub identity_hash: BytesN<32>,
    /// URI of the off-chain identity document (https / ipfs).
    pub metadata_uri: String,
    /// Ledger timestamp at registration.
    pub registered_at: u64,
    /// Deactivated identities cannot receive new certificates.
    pub active: bool,
}

/// A certificate binding two registered agents.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Certificate {
    /// SHA-256 of the full off-chain certificate document.
    pub cert_hash: BytesN<32>,
    /// Identity hash of the first party.
    pub agent_a: BytesN<32>,
    /// Identity hash of the second party.
    pub agent_b: BytesN<32>,
    /// Address that issued the certificate (only it can revoke).
    pub issuer: Address,
    /// Ledger timestamp at issuance.
    pub issued_at: u64,
    pub status: CertStatus,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Agent(BytesN<32>),
    Cert(BytesN<32>),
    AgentCount,
    CertCount,
    Admin,
    Issuer(Address),
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    AgentAlreadyRegistered = 1,
    AgentNotFound = 2,
    AgentInactive = 3,
    CertificateAlreadyExists = 4,
    CertificateNotFound = 5,
    SameAgentTwice = 6,
    NotIssuer = 7,
    AlreadyRevoked = 8,
    NotOwner = 9,
}

// Aim for four weeks at five seconds per ledger. Renew in the last two
// weeks so frequent mutations don't pay for tiny extensions every time.
fn extend_registry_ttl(env: &Env, keys: &[DataKey]) {
    const TARGET: u32 = 28 * 17_280;
    const THRESHOLD: u32 = TARGET / 2;
    env.storage().instance().extend_ttl(THRESHOLD, TARGET);
    for key in keys {
        env.storage().persistent().extend_ttl(key, THRESHOLD, TARGET);
    }
}

#[contract]
pub struct AgentRegistryContract;

#[contractimpl]
impl AgentRegistryContract {
    /// The administrator manages the issuer list and starts as its only member.
    pub fn __constructor(env: Env, admin: Address) {
        let storage = env.storage().persistent();
        storage.set(&DataKey::Admin, &admin);
        let issuer = DataKey::Issuer(admin);
        storage.set(&issuer, &true);
        extend_registry_ttl(&env, &[DataKey::Admin, issuer]);
    }

    /// Grant or withdraw permission to issue new certificates. This does not
    /// change existing certificates or who can revoke them.
    pub fn set_issuer(env: Env, issuer: Address, authorized: bool) {
        let storage = env.storage().persistent();
        let admin: Address = storage.get(&DataKey::Admin).unwrap();
        admin.require_auth();
        let key = DataKey::Issuer(issuer);
        if authorized {
            storage.set(&key, &true);
            extend_registry_ttl(&env, &[DataKey::Admin, key]);
        } else {
            storage.remove(&key);
            extend_registry_ttl(&env, &[DataKey::Admin]);
        }
    }

    /// Register an agent identity by hash.
    ///
    /// `owner` must authorize the call and becomes the only address that can
    /// deactivate the identity. Re-registering the same hash is rejected, so
    /// an identity hash is a stable, first-come claim.
    pub fn register_agent(
        env: Env,
        owner: Address,
        identity_hash: BytesN<32>,
        metadata_uri: String,
    ) -> Result<AgentRecord, Error> {
        owner.require_auth();
        let key = DataKey::Agent(identity_hash.clone());
        if env.storage().persistent().has(&key) {
            return Err(Error::AgentAlreadyRegistered);
        }
        let record = AgentRecord {
            owner,
            identity_hash: identity_hash.clone(),
            metadata_uri,
            registered_at: env.ledger().timestamp(),
            active: true,
        };
        env.storage().persistent().set(&key, &record);
        let count: u64 = env
            .storage()
            .instance()
            .get(&DataKey::AgentCount)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::AgentCount, &(count + 1));
        extend_registry_ttl(&env, &[key]);
        env.events()
            .publish((symbol_short!("agent"), symbol_short!("register")), identity_hash);
        Ok(record)
    }

    /// Fetch an agent record by identity hash, if registered.
    pub fn get_agent(env: Env, identity_hash: BytesN<32>) -> Option<AgentRecord> {
        env.storage()
            .persistent()
            .get(&DataKey::Agent(identity_hash))
    }

    /// Deactivate an identity. Only its owner can do this. Existing
    /// certificates stay verifiable; no new ones can be issued to it.
    pub fn deactivate_agent(env: Env, identity_hash: BytesN<32>) -> Result<(), Error> {
        let key = DataKey::Agent(identity_hash.clone());
        let mut record: AgentRecord = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(Error::AgentNotFound)?;
        record.owner.require_auth();
        if !record.active {
            return Err(Error::AgentInactive);
        }
        record.active = false;
        env.storage().persistent().set(&key, &record);
        extend_registry_ttl(&env, &[key]);
        env.events()
            .publish((symbol_short!("agent"), symbol_short!("deactiv")), identity_hash);
        Ok(())
    }

    /// Issue a certificate binding two registered, active agents.
    ///
    /// `issuer` must be on the issuer list and authorize the call.
    /// The full certificate document stays off-chain; only its SHA-256
    /// hash is anchored here.
    pub fn issue_certificate(
        env: Env,
        issuer: Address,
        agent_a: BytesN<32>,
        agent_b: BytesN<32>,
        cert_hash: BytesN<32>,
    ) -> Result<Certificate, Error> {
        issuer.require_auth();
        let issuer_key = DataKey::Issuer(issuer.clone());
        if !env.storage().persistent().has(&issuer_key) {
            return Err(Error::NotIssuer);
        }
        if agent_a == agent_b {
            return Err(Error::SameAgentTwice);
        }
        let party_a = DataKey::Agent(agent_a.clone());
        let party_b = DataKey::Agent(agent_b.clone());
        for party in [&party_a, &party_b] {
            let record: AgentRecord = env
                .storage()
                .persistent()
                .get(party)
                .ok_or(Error::AgentNotFound)?;
            if !record.active {
                return Err(Error::AgentInactive);
            }
        }
        let key = DataKey::Cert(cert_hash.clone());
        if env.storage().persistent().has(&key) {
            return Err(Error::CertificateAlreadyExists);
        }
        let cert = Certificate {
            cert_hash: cert_hash.clone(),
            agent_a,
            agent_b,
            issuer,
            issued_at: env.ledger().timestamp(),
            status: CertStatus::Active,
        };
        env.storage().persistent().set(&key, &cert);
        let count: u64 = env
            .storage()
            .instance()
            .get(&DataKey::CertCount)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::CertCount, &(count + 1));
        extend_registry_ttl(&env, &[key, issuer_key, party_a, party_b]);
        env.events()
            .publish((symbol_short!("cert"), symbol_short!("issue")), cert_hash);
        Ok(cert)
    }

    /// Verify a certificate by hash. Returns the full public record
    /// (parties, issuer, issue time, status) or `None` if the hash was
    /// never issued. This is the privacy-preserving check anyone can run:
    /// possession of the certificate document lets you recompute its hash
    /// and confirm it matches an active on-chain record.
    pub fn verify_certificate(env: Env, cert_hash: BytesN<32>) -> Option<Certificate> {
        env.storage().persistent().get(&DataKey::Cert(cert_hash))
    }

    /// Convenience check: true only if the certificate exists and is active.
    pub fn is_valid(env: Env, cert_hash: BytesN<32>) -> bool {
        match Self::verify_certificate(env, cert_hash) {
            Some(cert) => cert.status == CertStatus::Active,
            None => false,
        }
    }

    /// Revoke a certificate. Only the original issuer can revoke, and
    /// revocation is permanent and publicly visible via `verify_certificate`.
    pub fn revoke_certificate(env: Env, cert_hash: BytesN<32>) -> Result<(), Error> {
        let key = DataKey::Cert(cert_hash.clone());
        let mut cert: Certificate = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(Error::CertificateNotFound)?;
        cert.issuer.require_auth();
        if cert.status == CertStatus::Revoked {
            return Err(Error::AlreadyRevoked);
        }
        cert.status = CertStatus::Revoked;
        env.storage().persistent().set(&key, &cert);
        extend_registry_ttl(&env, &[key]);
        env.events()
            .publish((symbol_short!("cert"), symbol_short!("revoke")), cert_hash);
        Ok(())
    }

    /// Total registered agents.
    pub fn agent_count(env: Env) -> u64 {
        env.storage()
            .instance()
            .get(&DataKey::AgentCount)
            .unwrap_or(0)
    }

    /// Total issued certificates (including revoked ones).
    pub fn certificate_count(env: Env) -> u64 {
        env.storage()
            .instance()
            .get(&DataKey::CertCount)
            .unwrap_or(0)
    }
}

mod test;
