use zk_mesh::tracker::{Event, Reason, State, Timing, Tracker};

const P: [u8; 48] = [1; 48];
const Q: [u8; 48] = [2; 48];

fn t() -> Tracker {
    Tracker::new(Timing {
        period: 20,
        window: 30,
        epoch_secs: 86_400,
    })
}

#[test]
fn defaults_match_design() {
    let d = Timing::default();
    assert_eq!((d.period, d.window, d.epoch_secs), (20, 30, 86_400));
}

#[test]
fn admitted_then_missed_at_21_is_suspect() {
    let mut tr = t();
    assert_eq!(tr.on_valid(P, 0, 1), vec![Event::Admitted(P)]);
    assert!(tr.tick(20).is_empty());
    assert_eq!(tr.tick(21), vec![Event::Alarm(P, Reason::Missed)]);
    assert_eq!(tr.state(&P), Some(State::Suspect { since: 21 }));
    assert!(
        tr.allows_traffic(&P),
        "a suspect device keeps its traffic during the re-proof window"
    );
}

#[test]
fn quarantined_once_window_runs_out() {
    let mut tr = t();
    tr.on_valid(P, 0, 1);
    tr.tick(21);
    assert!(tr.tick(51).is_empty(), "window is 30 s from 21");
    assert_eq!(tr.tick(52), vec![Event::Quarantined(P)]);
    assert_eq!(tr.state(&P), Some(State::Quarantined { since: 52 }));
    assert!(!tr.allows_traffic(&P));
}

#[test]
fn reprove_within_window_clears() {
    let mut tr = t();
    tr.on_valid(P, 0, 1);
    tr.tick(21);
    assert_eq!(tr.on_valid(P, 40, 1), vec![Event::Cleared(P)]);
    assert_eq!(tr.state(&P), Some(State::Trusted));
}

#[test]
fn reprove_after_quarantine_readmits_and_logs() {
    let mut tr = t();
    tr.on_valid(P, 0, 1);
    tr.tick(21);
    tr.tick(52);
    assert_eq!(tr.on_valid(P, 60, 1), vec![Event::Readmitted(P)]);
    assert_eq!(tr.state(&P), Some(State::Trusted));
    assert_eq!(
        tr.history(&P).len(),
        1,
        "the quarantine episode stays logged"
    );
    assert_eq!(tr.history(&P)[0], (52, 60));
}

#[test]
fn bad_proof_from_trusted_device_makes_it_suspect() {
    let mut tr = t();
    tr.on_valid(P, 0, 1);
    assert_eq!(
        tr.on_invalid(Some(P), 5, Reason::BadProof),
        vec![Event::Alarm(P, Reason::BadProof)]
    );
    assert_eq!(tr.state(&P), Some(State::Suspect { since: 5 }));
}

#[test]
fn clone_on_two_links_within_one_period() {
    let mut tr = t();
    tr.on_valid(P, 0, 1);
    assert_eq!(tr.on_valid(P, 3, 2), vec![Event::Clone(P)]);
    // Same link, or a whole period later from a new address (the device moved), is normal re-proving.
    assert!(tr.on_valid(P, 25, 2).is_empty());
    assert!(tr.on_valid(P, 45, 3).is_empty());
}

#[test]
fn revoked_is_quarantined_immediately() {
    let mut tr = t();
    tr.on_valid(P, 0, 1);
    assert_eq!(
        tr.on_invalid(Some(P), 7, Reason::Revoked),
        vec![Event::Alarm(P, Reason::Revoked), Event::Quarantined(P)]
    );
    assert!(!tr.allows_traffic(&P));
}

#[test]
fn unknown_and_rejected_never_get_traffic() {
    let mut tr = t();
    assert!(!tr.allows_traffic(&Q));
    assert_eq!(
        tr.on_invalid(None, 1, Reason::BadProof),
        vec![Event::Rejected(Reason::BadProof)]
    );
    assert!(!tr.allows_traffic(&Q));
}

#[test]
fn many_devices_independent() {
    let mut tr = t();
    for i in 0..500u16 {
        let mut p = [0u8; 48];
        p[..2].copy_from_slice(&i.to_be_bytes());
        tr.on_valid(p, (i % 20) as u64, 1);
    }
    // Everyone re-proves every 20 s except device 7.
    for now in (20..=60).step_by(5) {
        for i in 0..500u16 {
            if i == 7 {
                continue;
            }
            let mut p = [0u8; 48];
            p[..2].copy_from_slice(&i.to_be_bytes());
            if now % 20 == (i % 20) as u64 % 20 || now % 5 == 0 {
                tr.on_valid(p, now, 1);
            }
        }
        tr.tick(now);
    }
    let mut p7 = [0u8; 48];
    p7[..2].copy_from_slice(&7u16.to_be_bytes());
    assert!(matches!(tr.state(&p7), Some(State::Suspect { .. })));
    assert_eq!(tr.count(|s| matches!(s, State::Trusted)), 499);
}
