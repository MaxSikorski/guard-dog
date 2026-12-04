//! The process policy is independent of the privileges of the test runner.

use gd_core::privilege::{
    CredentialPath, PrivilegedGroup, ProcessFacts, Refusal, RuntimeSocket, check,
};

#[test]
fn unsafe_process_facts_are_refused_in_order() {
    let mut facts = ProcessFacts::new(0);
    facts.effective_capabilities = 1;
    facts.permitted_capabilities = 1 << 63;
    facts.privileged_groups = vec![
        PrivilegedGroup::Adm,
        PrivilegedGroup::Wheel,
        PrivilegedGroup::Sudo,
        PrivilegedGroup::Lxd,
        PrivilegedGroup::Podman,
        PrivilegedGroup::Docker,
        PrivilegedGroup::Docker,
    ];
    facts.writable_sockets = vec![RuntimeSocket::Podman, RuntimeSocket::Docker];
    facts.accessible_credentials = vec![CredentialPath::ClnRpc, CredentialPath::BitcoinCookie];

    let expected = [
        (Refusal::RunningAsRoot, "unprivileged user"),
        (Refusal::EffectiveCapabilities, "AmbientCapabilities="),
        (Refusal::PermittedCapabilities, "CapabilityBoundingSet="),
        (
            Refusal::PrivilegedGroup(PrivilegedGroup::Docker),
            "docker group",
        ),
        (
            Refusal::PrivilegedGroup(PrivilegedGroup::Podman),
            "podman group",
        ),
        (Refusal::PrivilegedGroup(PrivilegedGroup::Lxd), "lxd group"),
        (
            Refusal::PrivilegedGroup(PrivilegedGroup::Sudo),
            "sudo group",
        ),
        (
            Refusal::PrivilegedGroup(PrivilegedGroup::Wheel),
            "wheel group",
        ),
        (Refusal::PrivilegedGroup(PrivilegedGroup::Adm), "adm group"),
        (
            Refusal::WritableSocket(RuntimeSocket::Docker),
            "read-only socket proxy",
        ),
        (
            Refusal::WritableSocket(RuntimeSocket::Podman),
            "read-only socket proxy",
        ),
        (
            Refusal::AccessibleCredential(CredentialPath::BitcoinCookie),
            "rpcauth",
        ),
        (
            Refusal::AccessibleCredential(CredentialPath::ClnRpc),
            "clnrest",
        ),
    ];

    let refusals = check(&facts).unwrap_err();
    assert_eq!(refusals.len(), expected.len());
    for (actual, (expected, hint)) in refusals.iter().zip(expected) {
        assert_eq!(*actual, expected);
        assert!(actual.to_string().contains(hint), "{actual}");
    }
    facts.euid = 1000;
    assert_eq!(check(&facts).unwrap_err(), &refusals[1..]);
}
