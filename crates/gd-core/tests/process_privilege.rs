//! The process policy is independent of the privileges of the test runner.

use gd_core::privilege::{
    CredentialPath, PrivilegedGroup, ProcessFacts, Refusal, RuntimeSocket, check,
};

#[test]
fn unsafe_process_facts_are_refused_in_order() {
    let mut facts = ProcessFacts::new(0);
    facts.user_ids = vec![0, 1000, 1000, 1000];
    facts.effective_capabilities = 1;
    facts.permitted_capabilities = 1 << 63;
    facts.privileged_groups = PrivilegedGroup::ALL.into_iter().rev().collect();
    facts.privileged_groups.push(PrivilegedGroup::Docker);
    facts.writable_sockets = RuntimeSocket::ALL.into_iter().rev().collect();
    facts.accessible_credentials = CredentialPath::ALL.into_iter().rev().collect();

    let expected = [
        (Refusal::RunningAsRoot, "unprivileged user"),
        (Refusal::SwitchableIds, "never through a setuid or setgid"),
        (Refusal::EffectiveCapabilities, "AmbientCapabilities="),
        (Refusal::PermittedCapabilities, "CapabilityBoundingSet="),
        (
            Refusal::PrivilegedGroup(PrivilegedGroup::Root),
            "the root group",
        ),
        (
            Refusal::PrivilegedGroup(PrivilegedGroup::Docker),
            "the docker group",
        ),
        (
            Refusal::PrivilegedGroup(PrivilegedGroup::Podman),
            "the podman group",
        ),
        (
            Refusal::PrivilegedGroup(PrivilegedGroup::Lxd),
            "the lxd group",
        ),
        (
            Refusal::PrivilegedGroup(PrivilegedGroup::IncusAdmin),
            "the incus-admin group",
        ),
        (
            Refusal::PrivilegedGroup(PrivilegedGroup::Libvirt),
            "the libvirt group",
        ),
        (
            Refusal::PrivilegedGroup(PrivilegedGroup::Sudo),
            "the sudo group",
        ),
        (
            Refusal::PrivilegedGroup(PrivilegedGroup::Wheel),
            "the wheel group",
        ),
        (
            Refusal::PrivilegedGroup(PrivilegedGroup::Adm),
            "the adm group",
        ),
        (
            Refusal::PrivilegedGroup(PrivilegedGroup::Disk),
            "the disk group",
        ),
        (
            Refusal::WritableSocket(RuntimeSocket::Docker),
            "read-only socket proxy",
        ),
        (
            Refusal::WritableSocket(RuntimeSocket::Podman),
            "read-only socket proxy",
        ),
        (
            Refusal::WritableSocket(RuntimeSocket::Containerd),
            "the raw containerd socket",
        ),
        (
            Refusal::AccessibleCredential(CredentialPath::BitcoinCookie),
            "rpcauth",
        ),
        (
            Refusal::AccessibleCredential(CredentialPath::LndAdminMacaroon),
            "info:read",
        ),
        (
            Refusal::AccessibleCredential(CredentialPath::ClnRpc),
            "clnrest",
        ),
    ];

    let refusals = check(&facts).unwrap_err();
    assert_eq!(refusals.len(), expected.len(), "{refusals:?}");
    for (actual, (expected, hint)) in refusals.iter().zip(expected) {
        assert_eq!(*actual, expected);
        assert!(actual.to_string().contains(hint), "{actual}");
    }
    facts.user_ids = vec![1000; 4];
    assert_eq!(check(&facts).unwrap_err(), &refusals[2..]);
}

#[test]
fn every_user_id_counts_and_mixed_ids_are_refused() {
    let refused = |user_ids: &[u32], group_ids: &[u32]| {
        let mut facts = ProcessFacts::new(1000);
        facts.user_ids = user_ids.to_vec();
        facts.group_ids = group_ids.to_vec();
        check(&facts).err().unwrap_or_default()
    };
    let same = [1000; 4];
    assert!(refused(&same, &same).is_empty());
    // Real, effective, saved, filesystem: root in any slot is root.
    for slot in 0..4 {
        let mut ids = same;
        ids[slot] = 0;
        assert_eq!(
            refused(&ids, &same),
            [Refusal::RunningAsRoot, Refusal::SwitchableIds],
            "uid slot {slot}",
        );
        let mut ids = same;
        ids[slot] = 1001;
        assert_eq!(
            refused(&same, &ids),
            [Refusal::SwitchableIds],
            "gid slot {slot}"
        );
    }
    // A user ID nobody read is never a pass.
    assert_eq!(refused(&[], &same), [Refusal::RunningAsRoot]);
}

#[test]
fn credential_hints_name_the_narrow_replacement() {
    let hint = |path| Refusal::AccessibleCredential(path).to_string();
    let cookie = hint(CredentialPath::BitcoinCookie);
    for phrase in ["rpcauth", "rpcwhitelist", "rpcwhitelistdefault=0"] {
        assert!(cookie.contains(phrase), "{cookie}");
    }
    let rune = hint(CredentialPath::ClnRpc);
    assert!(
        rune.contains("a rune with restrictions method=getinfo and pnum=0"),
        "{rune}"
    );
    let macaroon = hint(CredentialPath::LndAdminMacaroon);
    assert!(
        macaroon.contains("bake a macaroon with only info:read and give Guard Dog that one"),
        "{macaroon}"
    );
}
