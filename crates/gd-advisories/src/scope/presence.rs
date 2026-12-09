//! Where a product is on one setup (design R7, section 4.3 "Presence"): its
//! instances, the packages inside services, the platform, and the forks and
//! bundles that may contain it. An instance leaves any search set only by a
//! witness of its absence, and never while another fact on it shows it answered.

use std::collections::BTreeSet;

use gd_core::{
    CatalogId, Claim, Fact, InstanceRef, Observed, PackageState, PlainVersion, Presence,
    ServiceState, Subject, Unknown, UnknownReason as FactUnknown,
};

use super::{
    AnswerSubject, Blocked, ClearingClaim, Component, DecidingFact, Located, PresenceGap, Product,
    ProductKind, ProductPresence, Products, Reading, Setup, UncorroboratedReason,
    clearing_witnesses, facts_where, merged, reading,
};
use crate::version::RcEvidence;

/// `gd_core::UnknownReason` to a presence gap, one to one by name.
fn gap(reason: FactUnknown) -> PresenceGap {
    match reason {
        FactUnknown::NotChecked => PresenceGap::NotChecked,
        FactUnknown::NoPermission => PresenceGap::NoPermission,
        FactUnknown::NoReply => PresenceGap::NoReply,
        FactUnknown::Unparsable => PresenceGap::Unparsable,
        FactUnknown::Conflict => PresenceGap::Conflict,
        FactUnknown::NotSupportedHere => PresenceGap::NotSupportedHere,
        FactUnknown::IncompleteCoverage => PresenceGap::IncompleteCoverage,
        FactUnknown::Unidentified => PresenceGap::Unidentified,
    }
}

fn on(fact: &Fact, i: &InstanceRef) -> bool {
    matches!(&fact.subject, Subject::Service(s) if s == i)
}

fn is_state_fact(fact: &Fact, i: &InstanceRef) -> bool {
    on(fact, i) && matches!(fact.claim, Claim::Service { .. })
}

/// Every instance of `catalog` that any fact of the setup names, whatever its
/// claim: a blur keeps the fact, so it never makes an instance disappear.
fn instances_of(setup: &Setup, catalog: &CatalogId) -> BTreeSet<InstanceRef> {
    setup
        .facts()
        .iter()
        .filter_map(|f| match &f.subject {
            Subject::Service(i) if &i.catalog == catalog => Some(i.clone()),
            _ => None,
        })
        .collect()
}

/// A lost candidate list (`BlindSpot { Services, TooBig }`, on any subject): a
/// list nobody could keep may have named any service.
fn candidates_lost(setup: &Setup) -> bool {
    setup.facts().iter().any(|f| {
        matches!(
            &f.claim,
            Claim::BlindSpot {
                area: gd_core::Area::Services,
                what: gd_core::BlindSpotKind::TooBig,
                ..
            }
        )
    })
}

fn kind_of(products: &Products, id: &CatalogId) -> Option<ProductKind> {
    products.get(id).map(|p| p.kind)
}

/// Something unidentified may be this product.
fn unidentified(setup: &Setup, products: &Products, id: &CatalogId) -> bool {
    setup.view().may_be_unidentified(id)
        || (candidates_lost(setup) && kind_of(products, id) == Some(ProductKind::Service))
}

/// A fact that implies presence reads as "it answered"; a service fact that does
/// not, as its own state.
static ANSWERED: ServiceState = ServiceState::Running;

fn presence_reading(fact: &Fact) -> Option<Reading<'_, ServiceState>> {
    if !fact.claim.compatible_with_absence() {
        return Some(Reading::Seen(&ANSWERED));
    }
    match &fact.claim {
        Claim::Service { state, .. } => Some(reading(state)),
        _ => None,
    }
}

/// What a `NotFound` instance's absence check found.
pub(crate) enum Absence {
    /// Witnessed absent, by these facts.
    Witnessed(Vec<DecidingFact>),
    /// No witness.
    NoWitness,
    /// A fact on the instance shows it answered, or the readings disagree.
    Disagree,
}

/// Whether instance `i` is witnessed absent: its folded state is `NotFound`, and
/// its state facts and every fact on it that implies presence agree, with a
/// witness from the allowlist row for its kind (services: `InstanceAbsence`;
/// devices, apps and miners: `DeviceAbsence`).
pub(crate) fn absence(setup: &Setup, products: &Products, i: &InstanceRef) -> Absence {
    if !matches!(
        setup.view().state(i),
        Observed::Seen(ServiceState::NotFound(_))
    ) {
        return Absence::NoWitness;
    }
    let claim = match kind_of(products, &i.catalog) {
        Some(ProductKind::Service) => ClearingClaim::InstanceAbsence,
        Some(ProductKind::Device | ProductKind::App | ProductKind::Miner) => {
            ClearingClaim::DeviceAbsence
        }
        _ => return Absence::NoWitness,
    };
    let subject = Subject::Service(i.clone());
    match clearing_witnesses(
        claim,
        setup,
        |f| on(f, i),
        |_| true,
        presence_reading,
        |s| matches!(s, ServiceState::NotFound(_)),
        |a, b| a == b,
        &subject,
    ) {
        Ok(w) => Absence::Witnessed(w),
        Err(Blocked::NoWitness) => Absence::NoWitness,
        Err(Blocked::SourcesDisagree) => Absence::Disagree,
    }
}

/// The absence witnesses of `i`, if it is witnessed absent.
pub(crate) fn witnessed_absent(
    setup: &Setup,
    products: &Products,
    i: &InstanceRef,
) -> Option<Vec<DecidingFact>> {
    match absence(setup, products, i) {
        Absence::Witnessed(w) => Some(w),
        Absence::NoWitness | Absence::Disagree => None,
    }
}

fn version_reading(fact: &Fact) -> Option<Reading<'_, PlainVersion>> {
    match &fact.claim {
        Claim::Service { version, .. } => Some(reading(version)),
        _ => None,
    }
}

/// The witnesses that let an instance's folded version clear.
fn version_clears(
    setup: &Setup,
    i: &InstanceRef,
) -> Result<Vec<DecidingFact>, UncorroboratedReason> {
    let Observed::Seen(folded) = setup.view().service(i) else {
        return Err(UncorroboratedReason::NoClearingSource);
    };
    clearing_witnesses(
        ClearingClaim::ServiceVersion,
        setup,
        |f| is_state_fact(f, i),
        |_| true,
        version_reading,
        |w| *w == folded,
        |a, b| a == b,
        &Subject::Service(i.clone()),
    )
    .map_err(UncorroboratedReason::from)
}

/// `RcEvidence::Reported` only when the instance's version clears and its
/// witnesses also read the full build, `rcN` included (an `RcSuffix` row);
/// anything else is `RcEvidence::Unknown`.
pub fn rc_evidence(setup: &Setup, instance: &InstanceRef) -> RcEvidence {
    let Ok(witnesses) = version_clears(setup, instance) else {
        return RcEvidence::Unknown;
    };
    let Observed::Seen(folded) = setup.view().service(instance) else {
        return RcEvidence::Unknown;
    };
    let chosen: Vec<&Fact> = witnesses
        .iter()
        .filter_map(|w| setup.fact(w.fact()))
        .collect();
    let rc = clearing_witnesses(
        ClearingClaim::RcSuffix,
        setup,
        |f| chosen.iter().any(|c| std::ptr::eq(*c, f)),
        |_| true,
        version_reading,
        |v| *v == folded,
        |a, b| a == b,
        &Subject::Service(instance.clone()),
    );
    if rc.is_ok() {
        RcEvidence::Reported
    } else {
        RcEvidence::Unknown
    }
}

fn state_facts_present(setup: &Setup, i: &InstanceRef) -> Vec<DecidingFact> {
    facts_where(setup, ClearingClaim::InstanceAbsence, |f| {
        is_state_fact(f, i)
            && matches!(
                &f.claim,
                Claim::Service {
                    state: Observed::Seen(ServiceState::Running | ServiceState::Stopped),
                    ..
                }
            )
    })
}

fn located_instance(
    setup: &Setup,
    i: &InstanceRef,
    running: bool,
    via: Option<Component>,
) -> Located {
    Located {
        subject: AnswerSubject::Instance(i.clone()),
        version: setup.view().service(i),
        rc: rc_evidence(setup, i),
        running,
        clears: version_clears(setup, i),
        sources: facts_where(setup, ClearingClaim::ServiceVersion, |f| {
            is_state_fact(f, i)
        }),
        via,
        present_by: state_facts_present(setup, i),
    }
}

/// What is known about product `id` on this setup. A product `products` lacks
/// is `(Product(id), NotChecked)`.
pub fn presence(setup: &Setup, products: &Products, id: &CatalogId) -> ProductPresence {
    let Some(product) = products.get(id) else {
        return ProductPresence::unknown_only(
            AnswerSubject::Product(id.clone()),
            PresenceGap::NotChecked,
        );
    };
    match product.kind {
        ProductKind::Service | ProductKind::Device | ProductKind::App | ProductKind::Miner => {
            service_presence(setup, products, product)
        }
        ProductKind::Package => package_presence(setup, products, product),
        ProductKind::Platform => platform_presence(setup, product),
    }
}

/// The instances a condition about `q` reads (design M8a, section 5.2): every
/// instance of `q` and of its fork and bundler components that any fact names
/// and that is not witnessed absent, sorted.
pub(crate) fn instances_in_scope(
    setup: &Setup,
    products: &Products,
    q: &CatalogId,
) -> BTreeSet<InstanceRef> {
    std::iter::once(q.clone())
        .chain(components(products, q).into_iter().map(|(c, _)| c))
        .flat_map(|id| instances_of(setup, &id))
        .filter(|i| witnessed_absent(setup, products, i).is_none())
        .collect()
}

/// Every fork and bundler that may contain `p`, transitively, sorted, with how.
fn components(products: &Products, p: &CatalogId) -> Vec<(CatalogId, Component)> {
    let mut found: Vec<(CatalogId, Component)> = Vec::new();
    let mut seen: BTreeSet<CatalogId> = BTreeSet::new();
    seen.insert(p.clone());
    let mut frontier = vec![p.clone()];
    let forks: BTreeSet<CatalogId> = products
        .forks_of(p)
        .into_iter()
        .map(|q| q.id.clone())
        .collect();
    while let Some(at) = frontier.pop() {
        let next = products
            .forks_of(&at)
            .into_iter()
            .chain(products.bundlers_of(&at))
            .map(|q| q.id.clone())
            .collect::<Vec<_>>();
        for q in next {
            if seen.insert(q.clone()) {
                let how = if forks.contains(&q) {
                    Component::Fork {
                        upstream: p.clone(),
                    }
                } else {
                    Component::Bundle { bundled: p.clone() }
                };
                found.push((q.clone(), how));
                frontier.push(q);
            }
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

fn service_presence(setup: &Setup, products: &Products, p: &Product) -> ProductPresence {
    let view = setup.view();
    let mut present = Vec::new();
    let mut unknown = Vec::new();
    let mut own_witnesses: Vec<DecidingFact> = Vec::new();
    let instances = instances_of(setup, &p.id);
    let mut all_absent = !instances.is_empty();
    for i in &instances {
        let has_state = setup.facts().iter().any(|f| is_state_fact(f, i));
        if !has_state {
            // Something named it, nobody read whether it runs.
            unknown.push((AnswerSubject::Instance(i.clone()), PresenceGap::NotChecked));
            all_absent = false;
            continue;
        }
        match view.state(i) {
            Observed::Seen(ServiceState::Running) => {
                present.push(located_instance(setup, i, true, None));
                all_absent = false;
            }
            Observed::Seen(ServiceState::Stopped) => {
                present.push(located_instance(setup, i, false, None));
                all_absent = false;
            }
            Observed::Seen(ServiceState::NotFound(_)) => match absence(setup, products, i) {
                Absence::Witnessed(w) => own_witnesses.extend(w),
                Absence::NoWitness => {
                    unknown.push((
                        AnswerSubject::Instance(i.clone()),
                        PresenceGap::IncompleteCoverage,
                    ));
                    all_absent = false;
                }
                Absence::Disagree => {
                    unknown.push((AnswerSubject::Instance(i.clone()), PresenceGap::Conflict));
                    all_absent = false;
                }
            },
            Observed::Unknown(u) => {
                unknown.push((AnswerSubject::Instance(i.clone()), gap(u.reason)));
                all_absent = false;
            }
        }
    }

    let mut component_witnesses: Vec<DecidingFact> = Vec::new();
    let mut components_absent = true;
    let mut component_unknown = Vec::new();
    let mut any_component_unidentified = false;
    for (f, how) in components(products, &p.id) {
        let f_instances = instances_of(setup, &f);
        let f_unidentified = unidentified(setup, products, &f);
        any_component_unidentified |= f_unidentified;
        let mut resolved = !f_instances.is_empty() && !f_unidentified;
        let mut f_absent = !f_instances.is_empty();
        for c in &f_instances {
            let has_state = setup.facts().iter().any(|x| is_state_fact(x, c));
            match view.state(c) {
                Observed::Seen(ServiceState::Running) if has_state => {
                    present.push(located_instance(setup, c, true, Some(how.clone())));
                    f_absent = false;
                }
                Observed::Seen(ServiceState::Stopped) if has_state => {
                    present.push(located_instance(setup, c, false, Some(how.clone())));
                    f_absent = false;
                }
                _ => match witnessed_absent(setup, products, c) {
                    Some(w) => component_witnesses.extend(w),
                    None => {
                        resolved = false;
                        f_absent = false;
                    }
                },
            }
        }
        if !resolved {
            component_unknown.push((
                AnswerSubject::Product(f.clone()),
                PresenceGap::ComponentUnchecked {
                    component: f.clone(),
                },
            ));
        }
        if !(resolved && f_absent) {
            components_absent = false;
        }
    }

    let p_unidentified = unidentified(setup, products, &p.id);
    if p_unidentified || any_component_unidentified {
        unknown.push((
            AnswerSubject::Product(p.id.clone()),
            PresenceGap::Unidentified,
        ));
    }
    if instances.is_empty() && !p_unidentified {
        unknown.push((
            AnswerSubject::Product(p.id.clone()),
            PresenceGap::NotChecked,
        ));
    }
    unknown.extend(component_unknown);

    let proved_absent = all_absent && components_absent && !p_unidentified && unknown.is_empty();
    let left = merged(&[&own_witnesses, &component_witnesses]);
    let present_by = merged(
        &present
            .iter()
            .map(|l: &Located| l.present_by.as_slice())
            .collect::<Vec<_>>(),
    );
    ProductPresence {
        absent_by: if proved_absent {
            left.clone()
        } else {
            Vec::new()
        },
        covered_by: if present.is_empty() { Vec::new() } else { left },
        present,
        unknown,
        proved_absent,
        present_by,
    }
}

fn package_reading(fact: &Fact, inside: &InstanceRef, product: &CatalogId) -> bool {
    on(fact, inside) && matches!(&fact.claim, Claim::Package { product: q, .. } if q == product)
}

fn presence_of(fact: &Fact) -> Option<Reading<'_, Presence>> {
    match &fact.claim {
        Claim::Package { presence, .. } => Some(reading(presence)),
        _ => None,
    }
}

fn package_version_of(fact: &Fact) -> Option<Reading<'_, PlainVersion>> {
    match &fact.claim {
        Claim::Package { version, .. } => Some(reading(version)),
        _ => None,
    }
}

/// Whether a package fact is a `PackageInContainer` witness of its own value.
fn witnesses_itself(setup: &Setup, index: usize, fact: &Fact) -> bool {
    let Claim::Package {
        presence, version, ..
    } = &fact.claim
    else {
        return false;
    };
    let own_value = match presence {
        Observed::Seen(Presence::Absent(_)) => true,
        Observed::Seen(Presence::Present) => matches!(version, Observed::Seen(_)),
        Observed::Unknown(_) => false,
    };
    own_value
        && super::deciding_fact(setup, index, ClearingClaim::PackageInContainer, false)
            .is_some_and(|d| d.clears())
}

fn package_presence(setup: &Setup, products: &Products, p: &Product) -> ProductPresence {
    let view = setup.view();
    // (a) every instance of a Service-kind product (or of a product the table
    // does not know) that nothing witnessed absent; (b) every container a
    // package fact for p names, whatever its kind.
    let mut containers: BTreeSet<InstanceRef> = BTreeSet::new();
    let mut every_instance: BTreeSet<InstanceRef> = BTreeSet::new();
    for f in setup.facts() {
        if let Subject::Service(i) = &f.subject {
            every_instance.insert(i.clone());
            if package_reading(f, i, &p.id) {
                containers.insert(i.clone());
            }
        }
    }
    let mut service_coverage_open = false;
    for i in &every_instance {
        let kind = kind_of(products, &i.catalog);
        if !matches!(kind, Some(ProductKind::Service) | None) {
            continue;
        }
        let witnessed = witnessed_absent(setup, products, i).is_some();
        if !witnessed {
            containers.insert(i.clone());
        }
        let state = view.state(i);
        if matches!(state, Observed::Unknown(_))
            || (matches!(state, Observed::Seen(ServiceState::NotFound(_))) && !witnessed)
        {
            service_coverage_open = true;
        }
    }

    let mut present = Vec::new();
    let mut unknown = Vec::new();
    let mut collapsible: Vec<FactUnknown> = Vec::new();
    let mut collapsible_subjects = Vec::new();
    let mut any_seen = false;
    let mut containers_settled = true;
    for r in &containers {
        let facts: Vec<(usize, &Fact)> = setup
            .facts()
            .iter()
            .enumerate()
            .filter(|(_, f)| package_reading(f, r, &p.id))
            .collect();
        let seen_version = facts.iter().any(|(_, f)| {
            matches!(
                &f.claim,
                Claim::Package {
                    version: Observed::Seen(_),
                    ..
                }
            )
        });
        let disagreement = facts.iter().any(|(_, f)| match &f.claim {
            Claim::Package {
                presence, version, ..
            } => [unknown_reason(presence), unknown_reason(version)]
                .into_iter()
                .flatten()
                .any(FactUnknown::records_disagreement),
            _ => false,
        });
        let state = view.state(r);
        if !matches!(
            state,
            Observed::Seen(ServiceState::Running | ServiceState::Stopped)
        ) {
            containers_settled = false;
        }
        let subject = AnswerSubject::Package {
            inside: r.clone(),
            product: p.id.clone(),
        };
        match view.package(r, &p.id) {
            Observed::Seen(PackageState::Installed(version)) => {
                any_seen = true;
                let clears = match &version {
                    Observed::Seen(folded) => clearing_witnesses(
                        ClearingClaim::PackageInContainer,
                        setup,
                        |f| package_reading(f, r, &p.id),
                        |_| true,
                        package_version_of,
                        |v| v == folded,
                        |a, b| a == b,
                        &Subject::Service(r.clone()),
                    )
                    .map_err(UncorroboratedReason::from),
                    Observed::Unknown(_) => Err(UncorroboratedReason::NoClearingSource),
                };
                present.push(Located {
                    subject,
                    version,
                    rc: RcEvidence::Reported,
                    running: !matches!(state, Observed::Seen(ServiceState::Stopped)),
                    clears,
                    sources: facts_where(setup, ClearingClaim::PackageInContainer, |f| {
                        package_reading(f, r, &p.id)
                    }),
                    via: None,
                    present_by: facts_where(setup, ClearingClaim::PackageInContainer, |f| {
                        package_reading(f, r, &p.id)
                            && matches!(
                                &f.claim,
                                Claim::Package {
                                    presence: Observed::Seen(Presence::Present),
                                    ..
                                }
                            )
                    }),
                });
            }
            Observed::Seen(PackageState::NotInstalled) => {
                any_seen = true;
                let running = matches!(
                    state,
                    Observed::Seen(ServiceState::Running | ServiceState::Stopped)
                );
                let witnessed = running
                    && clearing_witnesses(
                        ClearingClaim::PackageInContainer,
                        setup,
                        |f| package_reading(f, r, &p.id),
                        |_| true,
                        presence_of,
                        |v| matches!(v, Presence::Absent(_)),
                        |a, b| a == b,
                        &Subject::Service(r.clone()),
                    )
                    .is_ok();
                if !witnessed {
                    unknown.push((subject, PresenceGap::IncompleteCoverage));
                }
            }
            Observed::Unknown(u) => {
                // A recorded disagreement is kept, whatever the fold returned first.
                let reason = if disagreement {
                    FactUnknown::Conflict
                } else {
                    u.reason
                };
                if seen_version {
                    // Kept under its own subject, so its seen version still flags.
                    unknown.push((subject, gap(reason)));
                } else {
                    collapsible.push(reason);
                    collapsible_subjects.push((subject, gap(reason)));
                }
            }
        }
    }
    if any_seen {
        unknown.extend(collapsible_subjects);
    } else if !collapsible.is_empty() {
        let reason = if collapsible.iter().any(|r| r.records_disagreement()) {
            FactUnknown::Conflict
        } else {
            collapsible
                .iter()
                .min()
                .copied()
                .unwrap_or(FactUnknown::NotChecked)
        };
        unknown.push((AnswerSubject::Product(p.id.clone()), gap(reason)));
    } else if present.is_empty() && unknown.is_empty() {
        unknown.push((
            AnswerSubject::Product(p.id.clone()),
            PresenceGap::NotChecked,
        ));
    }

    let every_fact_witnesses_itself = setup.facts().iter().enumerate().all(|(index, f)| {
        !matches!(&f.claim, Claim::Package { product, .. } if product == &p.id)
            || witnesses_itself(setup, index, f)
    });
    let complete = containers_settled
        && !service_coverage_open
        && view.unidentified().next().is_none()
        && !candidates_lost(setup)
        && every_fact_witnesses_itself;
    let product_subject = AnswerSubject::Product(p.id.clone());
    if !complete && !unknown.contains(&(product_subject.clone(), PresenceGap::IncompleteCoverage)) {
        unknown.push((product_subject.clone(), PresenceGap::IncompleteCoverage));
    }
    // A container's files say nothing about the host's; the fact model can't
    // state host packages (`Claim::Package` on `Subject::Host` is a
    // `WrongSubject` blind spot). A host package claim and a reviewed source
    // for it come first, and then this push becomes `clearing_witnesses(
    // PackageOnHost, host package facts, ...)` with its own allowlist row.
    if any_seen {
        unknown.push((product_subject, PresenceGap::HostUnchecked));
    }
    let present_by = merged(
        &present
            .iter()
            .map(|l: &Located| l.present_by.as_slice())
            .collect::<Vec<_>>(),
    );
    ProductPresence {
        present,
        unknown,
        proved_absent: false,
        absent_by: Vec::new(),
        covered_by: Vec::new(),
        present_by,
    }
}

fn unknown_reason<T>(observed: &Observed<T>) -> Option<FactUnknown> {
    match observed {
        Observed::Seen(_) => None,
        Observed::Unknown(Unknown { reason, .. }) => Some(*reason),
    }
}

fn platform_facts(f: &Fact) -> bool {
    matches!(f.claim, Claim::Platform { .. })
}

fn platform_presence(setup: &Setup, p: &Product) -> ProductPresence {
    // The platform id is folded from `Setup` facts only (a platform fact on
    // another subject is consulted, never a witness and never the id).
    let ids: Vec<&CatalogId> = setup
        .facts()
        .iter()
        .filter(|f| f.subject == Subject::Setup)
        .filter_map(|f| match &f.claim {
            Claim::Platform { id, .. } => Some(id),
            _ => None,
        })
        .collect();
    let subject = AnswerSubject::Platform(p.id.clone());
    let folded = match ids.split_first() {
        None => Err(FactUnknown::NotChecked),
        Some((first, rest)) if rest.iter().all(|x| x == first) => Ok(*first),
        Some(_) => Err(FactUnknown::Conflict),
    };
    match folded {
        Err(reason) => ProductPresence::unknown_only(subject, gap(reason)),
        Ok(id) if id == &p.id => {
            let version = platform_version(setup, &p.id);
            let clears = match &version {
                Observed::Seen(folded) => clearing_witnesses(
                    ClearingClaim::PlatformVersion,
                    setup,
                    |f| matches!(&f.claim, Claim::Platform { id, .. } if id == &p.id),
                    |f| f.subject == Subject::Setup,
                    |f| match &f.claim {
                        Claim::Platform { version, .. } => Some(reading(version)),
                        _ => None,
                    },
                    |v| v == folded,
                    |a, b| a == b,
                    &Subject::Setup,
                )
                .map_err(UncorroboratedReason::from),
                Observed::Unknown(_) => Err(UncorroboratedReason::NoClearingSource),
            };
            let mine = |f: &Fact| {
                f.subject == Subject::Setup
                    && matches!(&f.claim, Claim::Platform { id, .. } if id == &p.id)
            };
            let present_by = facts_where(setup, ClearingClaim::PlatformExclusion, mine);
            ProductPresence {
                present: vec![Located {
                    subject,
                    version,
                    rc: RcEvidence::Reported,
                    running: true,
                    clears,
                    sources: facts_where(setup, ClearingClaim::PlatformVersion, mine),
                    via: None,
                    present_by: present_by.clone(),
                }],
                unknown: Vec::new(),
                proved_absent: false,
                absent_by: Vec::new(),
                covered_by: Vec::new(),
                present_by,
            }
        }
        Ok(other) => match clearing_witnesses(
            ClearingClaim::PlatformExclusion,
            setup,
            platform_facts,
            |f| f.subject == Subject::Setup,
            |f| match &f.claim {
                Claim::Platform { id, .. } => Some(Reading::Seen(id)),
                _ => None,
            },
            |id| id == other,
            |a, b| a == b,
            &Subject::Setup,
        ) {
            Ok(w) => ProductPresence {
                present: Vec::new(),
                unknown: Vec::new(),
                proved_absent: true,
                absent_by: w,
                covered_by: Vec::new(),
                present_by: Vec::new(),
            },
            Err(_) => ProductPresence::unknown_only(subject, PresenceGap::NotChecked),
        },
    }
}

/// The platform's version, folded from `Setup` facts only: a disagreement
/// recorded anywhere is `Conflict`; else agreeing seen values; else the
/// smallest reason.
fn platform_version(setup: &Setup, p: &CatalogId) -> Observed<PlainVersion> {
    let mut seen: Vec<&PlainVersion> = Vec::new();
    let mut reasons: Vec<FactUnknown> = Vec::new();
    for f in setup.facts().iter().filter(|f| f.subject == Subject::Setup) {
        if let Claim::Platform { id, version } = &f.claim
            && id == p
        {
            match version {
                Observed::Seen(v) => seen.push(v),
                Observed::Unknown(u) => reasons.push(u.reason),
            }
        }
    }
    if reasons.iter().any(|r| r.records_disagreement()) {
        return Observed::Unknown(Unknown::new(FactUnknown::Conflict));
    }
    match seen.split_first() {
        Some((first, rest)) if rest.iter().all(|v| v == first) => Observed::Seen((*first).clone()),
        Some(_) => Observed::Unknown(Unknown::new(FactUnknown::Conflict)),
        None => Observed::Unknown(Unknown::new(
            reasons.into_iter().min().unwrap_or(FactUnknown::NotChecked),
        )),
    }
}
