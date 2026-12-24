#![cfg(test)]

use super::*;
use soroban_sdk::testutils::{Address as _, Ledger};

fn setup() -> (Env, AgentRegistryContractClient<'static>) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(1_767_225_600); // 2026-01-01T00:00:00Z
    let contract_id = env.register(AgentRegistryContract, ());
    let client = AgentRegistryContractClient::new(&env, &contract_id);
    (env, client)
}

fn hash(env: &Env, byte: u8) -> BytesN<32> {
    BytesN::from_array(env, &[byte; 32])
}

fn register(env: &Env, client: &AgentRegistryContractClient, byte: u8) -> (Address, BytesN<32>) {
    let owner = Address::generate(env);
    let identity = hash(env, byte);
    client.register_agent(
        &owner,
        &identity,
        &String::from_str(env, "https://example.org/agents/identity.json"),
    );
    (owner, identity)
}

#[test]
fn register_and_get_agent() {
    let (env, client) = setup();
    let (owner, identity) = register(&env, &client, 1);

    let record = client.get_agent(&identity).expect("agent must exist");
    assert_eq!(record.owner, owner);
    assert_eq!(record.identity_hash, identity);
    assert!(record.active);
    assert_eq!(record.registered_at, 1_767_225_600);
    assert_eq!(client.agent_count(), 1);
    assert!(client.get_agent(&hash(&env, 99)).is_none());
}

#[test]
fn duplicate_registration_rejected() {
    let (env, client) = setup();
    let (_, identity) = register(&env, &client, 1);
    let other = Address::generate(&env);
    let result = client.try_register_agent(
        &other,
        &identity,
        &String::from_str(&env, "https://example.org/other.json"),
    );
    assert_eq!(result, Err(Ok(Error::AgentAlreadyRegistered)));
}

#[test]
fn full_certificate_lifecycle() {
    let (env, client) = setup();
    let (_, agent_a) = register(&env, &client, 1);
    let (_, agent_b) = register(&env, &client, 2);
    let issuer = Address::generate(&env);
    let cert_hash = hash(&env, 7);

    // Not issued yet.
    assert!(client.verify_certificate(&cert_hash).is_none());
    assert!(!client.is_valid(&cert_hash));

    let cert = client.issue_certificate(&issuer, &agent_a, &agent_b, &cert_hash);
    assert_eq!(cert.status, CertStatus::Active);
    assert_eq!(cert.agent_a, agent_a);
    assert_eq!(cert.agent_b, agent_b);
    assert_eq!(cert.issuer, issuer);
    assert_eq!(client.certificate_count(), 1);

    // Anyone can verify by hash.
    let verified = client.verify_certificate(&cert_hash).expect("cert exists");
    assert_eq!(verified, cert);
    assert!(client.is_valid(&cert_hash));

    // Revoke: record remains, status flips, validity ends.
    client.revoke_certificate(&cert_hash);
    let revoked = client.verify_certificate(&cert_hash).expect("cert exists");
    assert_eq!(revoked.status, CertStatus::Revoked);
    assert!(!client.is_valid(&cert_hash));

    // Double revoke is rejected.
    let result = client.try_revoke_certificate(&cert_hash);
    assert_eq!(result, Err(Ok(Error::AlreadyRevoked)));
}

#[test]
fn issue_requires_two_distinct_registered_agents() {
    let (env, client) = setup();
    let (_, agent_a) = register(&env, &client, 1);
    let issuer = Address::generate(&env);

    // Same agent twice.
    let result = client.try_issue_certificate(&issuer, &agent_a, &agent_a, &hash(&env, 7));
    assert_eq!(result, Err(Ok(Error::SameAgentTwice)));

    // Unregistered second party.
    let result = client.try_issue_certificate(&issuer, &agent_a, &hash(&env, 42), &hash(&env, 7));
    assert_eq!(result, Err(Ok(Error::AgentNotFound)));
}

#[test]
fn duplicate_certificate_rejected() {
    let (env, client) = setup();
    let (_, agent_a) = register(&env, &client, 1);
    let (_, agent_b) = register(&env, &client, 2);
    let issuer = Address::generate(&env);
    let cert_hash = hash(&env, 7);
    client.issue_certificate(&issuer, &agent_a, &agent_b, &cert_hash);
    let result = client.try_issue_certificate(&issuer, &agent_b, &agent_a, &cert_hash);
    assert_eq!(result, Err(Ok(Error::CertificateAlreadyExists)));
}

#[test]
fn deactivated_agent_cannot_receive_certificates() {
    let (env, client) = setup();
    let (_, agent_a) = register(&env, &client, 1);
    let (_, agent_b) = register(&env, &client, 2);
    client.deactivate_agent(&agent_b);
    assert!(!client.get_agent(&agent_b).unwrap().active);

    let issuer = Address::generate(&env);
    let result = client.try_issue_certificate(&issuer, &agent_a, &agent_b, &hash(&env, 7));
    assert_eq!(result, Err(Ok(Error::AgentInactive)));
}

#[test]
fn revoke_unknown_certificate_rejected() {
    let (env, client) = setup();
    let result = client.try_revoke_certificate(&hash(&env, 123));
    assert_eq!(result, Err(Ok(Error::CertificateNotFound)));
}
