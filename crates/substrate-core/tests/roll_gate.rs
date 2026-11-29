//! The roll's health gate (bug-249). A node an earlier roll destroyed, and
//! halted before re-creating, has no Node object. The gate must let a roll of
//! THAT node proceed, and refuse everything else that was refused before.

// Capitals in test names are deliberate emphasis, as in tests/posture.rs.
#![allow(non_snake_case)]

use std::collections::BTreeMap;
use substrate_core::gate::roll_gate;

fn expected() -> Vec<String> {
    ["s1-vm1", "s1-vm2", "s1-vm3", "s2-vm1", "s2-vm2"]
        .map(String::from)
        .to_vec()
}

fn states(pairs: &[(&str, bool)]) -> BTreeMap<String, bool> {
    pairs.iter().map(|(n, r)| (n.to_string(), *r)).collect()
}

#[test]
fn a_healthy_fleet_rolls_and_is_not_resuming() {
    let s = states(&[
        ("s1-vm1", true),
        ("s1-vm2", true),
        ("s1-vm3", true),
        ("s2-vm1", true),
        ("s2-vm2", true),
    ]);
    assert_eq!(roll_gate(&expected(), &s, "s1-vm2"), (false, vec![]));
}

#[test]
fn the_target_destroyed_by_a_halted_roll_is_RESUMED_not_refused() {
    // 2026-11-29: s1-vm2 destroyed, Node object deleted, roll halted.
    let s = states(&[
        ("s1-vm1", true),
        ("s1-vm3", true),
        ("s2-vm1", true),
        ("s2-vm2", true),
    ]);
    assert_eq!(roll_gate(&expected(), &s, "s1-vm2"), (true, vec![]));
}

#[test]
fn a_DIFFERENT_missing_node_still_blocks() {
    // Rolling s1-vm3 while s1-vm2 is missing would take two nodes out at once.
    let s = states(&[
        ("s1-vm1", true),
        ("s1-vm3", true),
        ("s2-vm1", true),
        ("s2-vm2", true),
    ]);
    assert_eq!(
        roll_gate(&expected(), &s, "s1-vm3"),
        (false, vec!["s1-vm2".to_string()])
    );
}

#[test]
fn a_target_that_exists_but_is_NotReady_is_still_refused() {
    // Present and NotReady is not "destroyed by a roll": it may be holding data.
    let s = states(&[
        ("s1-vm1", true),
        ("s1-vm2", false),
        ("s1-vm3", true),
        ("s2-vm1", true),
        ("s2-vm2", true),
    ]);
    assert_eq!(
        roll_gate(&expected(), &s, "s1-vm2"),
        (false, vec!["s1-vm2".to_string()])
    );
}

#[test]
fn an_unreadable_cluster_refuses_everything() {
    // No node states at all: the target looks "resumable", but every other
    // expected node is missing, so the roll is still refused.
    let (resuming, blocking) = roll_gate(&expected(), &BTreeMap::new(), "s1-vm2");
    assert!(resuming);
    assert_eq!(blocking.len(), 4);
}
