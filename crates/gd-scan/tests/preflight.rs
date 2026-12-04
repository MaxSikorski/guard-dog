//! Startup ordering tests with no credentials, sockets or lab.

use std::cell::Cell;

use gd_core::privilege::{PrivilegedGroup, ProcessFacts, Refusal};
use gd_scan::preflight::{BlindSpot, Error, run_with_facts};

#[test]
fn preflight_refuses_before_open_or_dial() {
    let credential_opens = Cell::new(0);
    let connection_attempts = Cell::new(0);
    let startup = |_| {
        credential_opens.set(credential_opens.get() + 1);
        connection_attempts.set(connection_attempts.get() + 1);
    };

    let mut facts = ProcessFacts::new(1000);
    facts.permitted_capabilities = 1;
    assert_eq!(
        run_with_facts(&facts, vec![], startup),
        Err(Error::Refused {
            reasons: vec![Refusal::PermittedCapabilities],
            blind_spots: vec![],
        }),
    );
    assert_eq!(credential_opens.get(), 0);
    assert_eq!(connection_attempts.get(), 0);

    assert_eq!(
        run_with_facts(&ProcessFacts::new(1000), vec![], startup),
        Ok(())
    );
    assert_eq!(credential_opens.get(), 1);
    assert_eq!(connection_attempts.get(), 1);
}

#[test]
fn unknown_group_is_reported_without_refusing_startup() {
    let gap = BlindSpot::Group(PrivilegedGroup::Docker);
    let seen = run_with_facts(&ProcessFacts::new(1000), vec![gap], |blind_spots| {
        blind_spots
    });
    assert_eq!(seen, Ok(vec![gap]));
    assert_eq!(gap.to_string(), "could not check group docker");

    let mut facts = ProcessFacts::new(1000);
    facts.effective_capabilities = 1;
    let error = run_with_facts(&facts, vec![gap], |_| ()).unwrap_err();
    assert!(error.to_string().contains("could not check group docker"));
}
