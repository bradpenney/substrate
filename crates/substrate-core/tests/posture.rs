//! The ported checks must reach the SAME verdict as the Python, and say it in
//! the same words.
//!
//! WHY THE EXACT STRINGS ARE ASSERTED
//! posture-check's output is its interface: a systemd unit runs it, and
//! `OnFailure` fires on the exit code while a human reads the lines. The
//! differential harness compares the two implementations' text, so a message
//! that is merely EQUIVALENT is a port that cannot be proven. Rewording a
//! finding is a deliberate act that should break these tests.
//!
//! Fixtures are inline rather than captured from the live cluster on purpose:
//! a test that needs a cluster only runs where there is one, and the failure
//! paths below — a namespace with no PSS label, an unexpected cluster-admin —
//! are states the real cluster had better never be in.

// Capitals in test names are deliberate emphasis on the thing that must not
// regress — the same convention the Python suite uses
// (`test_activity_ids_are_compared_as_STRINGS_not_ints`). A test name is read
// in a failure report, where "Deny" carries more than "deny".
#![allow(non_snake_case)]

use serde_json::json;
use substrate_core::config::BackupExpectation;
use substrate_core::posture::*;

// ───────────────────────────────────────────────────────── pod security

#[test]
fn pod_security_passes_when_every_namespace_carries_an_enforce_label() {
    let ns = json!({"items": [
        {"metadata": {"name": "kube-system",
                      "labels": {"pod-security.kubernetes.io/enforce": "privileged"}}},
        {"metadata": {"name": "wanderer",
                      "labels": {"pod-security.kubernetes.io/enforce": "restricted"}}},
    ]});
    let mut r = Report::default();
    check_pod_security(&ns, &mut r);
    assert_eq!(r.failures, Vec::<String>::new());
    assert_eq!(
        r.notes,
        vec!["pod security: 2/2 namespaces enforced, 1 below restricted, all expected"]
    );
}

#[test]
fn privileged_is_legitimate_ONLY_where_the_platform_listed_it() {
    // ADR-212. kube-system is on the expected list at privileged; a tenant
    // namespace set privileged is the decision an app team must not take.
    let ns = json!({"items": [
        {"metadata": {"name": "kube-system",
                      "labels": {"pod-security.kubernetes.io/enforce": "privileged"}}},
        {"metadata": {"name": "wanderer",
                      "labels": {"pod-security.kubernetes.io/enforce": "privileged"}}},
    ]});
    let mut r = Report::default();
    check_pod_security(&ns, &mut r);
    assert_eq!(
        r.failures,
        vec![
            "pod security below restricted without a platform decision: \
              wanderer (privileged, not on the expected list)"
        ]
    );
    assert!(r.notes.is_empty());
}

#[test]
fn a_listed_namespace_set_LOWER_than_its_listed_level_is_a_finding() {
    // cert-manager may be baseline. Privileged is a further loosening that
    // nobody decided on, even though the namespace is on the list.
    let expected = [("cert-manager", "baseline", "vendored")];
    let ns = json!({"items": [
        {"metadata": {"name": "cert-manager",
                      "labels": {"pod-security.kubernetes.io/enforce": "privileged"}}},
    ]});
    let mut r = Report::default();
    check_pod_security_against(&ns, &expected, &mut r);
    assert_eq!(
        r.failures,
        vec![
            "pod security below restricted without a platform decision: \
              cert-manager (privileged, expected no lower than baseline)"
        ]
    );
}

#[test]
fn a_listed_namespace_TIGHTER_than_listed_passes_and_counts_as_restricted() {
    // Tightening is never a finding: the list is a floor, not a pin.
    let expected = [("default", "baseline", "gate probe")];
    let ns = json!({"items": [
        {"metadata": {"name": "default",
                      "labels": {"pod-security.kubernetes.io/enforce": "restricted"}}},
    ]});
    let mut r = Report::default();
    check_pod_security_against(&ns, &expected, &mut r);
    assert!(r.failures.is_empty());
    assert_eq!(
        r.notes,
        vec!["pod security: 1/1 namespaces enforced, 0 below restricted, all expected"]
    );
}

#[test]
fn an_unknown_level_ranks_as_privileged() {
    let ns = json!({"items": [
        {"metadata": {"name": "hello-site",
                      "labels": {"pod-security.kubernetes.io/enforce": "Restricted"}}},
    ]});
    let mut r = Report::default();
    check_pod_security(&ns, &mut r);
    assert_eq!(
        r.failures,
        vec![
            "pod security below restricted without a platform decision: \
              hello-site (Restricted, not on the expected list)"
        ]
    );
}

#[test]
fn every_namespace_on_the_expected_list_at_its_level_passes() {
    // Every namespace on the list, at its listed level, passes and is counted.
    let items: Vec<_> = EXPECTED_BELOW_RESTRICTED
        .iter()
        .map(|(n, l, _)| {
            json!({"metadata": {"name": n,
            "labels": {"pod-security.kubernetes.io/enforce": l}}})
        })
        .collect();
    let mut r = Report::default();
    check_pod_security(&json!({ "items": items }), &mut r);
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    assert_eq!(r.notes.len(), 1);
}

#[test]
fn pod_security_fails_and_names_the_namespaces_with_no_label_at_all() {
    // The default for a NEW namespace. This is the state the check exists for.
    let ns = json!({"items": [
        {"metadata": {"name": "zeta", "labels": {}}},
        {"metadata": {"name": "alpha"}},
        {"metadata": {"name": "ok",
                      "labels": {"pod-security.kubernetes.io/enforce": "baseline"}}},
    ]});
    let mut r = Report::default();
    check_pod_security(&ns, &mut r);
    assert_eq!(
        r.failures,
        vec!["namespaces with NO Pod Security enforcement: alpha, zeta"],
        "names must be sorted, and a missing labels map counts as missing"
    );
    assert!(r.notes.is_empty());
}

// ───────────────────────────────────────────── pod security version (ADR-212)

fn nodes(versions: &[&str]) -> serde_json::Value {
    json!({"items": versions.iter().map(|v| json!({"status": {"nodeInfo": {"kubeletVersion": v}}})).collect::<Vec<_>>()})
}

#[test]
fn a_namespace_carrying_its_own_enforce_version_is_OVERRIDING_the_pin() {
    let ns = json!({"items": [
        {"metadata": {"name": "zeta", "labels": {
            "pod-security.kubernetes.io/enforce": "restricted",
            "pod-security.kubernetes.io/enforce-version": "latest"}}},
        {"metadata": {"name": "alpha", "labels": {
            "pod-security.kubernetes.io/enforce": "baseline",
            "pod-security.kubernetes.io/enforce-version": "v1.24"}}},
        {"metadata": {"name": "fine", "labels": {
            "pod-security.kubernetes.io/enforce": "restricted"}}},
    ]});
    let mut r = Report::default();
    check_pod_security_version(&ns, &nodes(&["v1.36.4+k0s"]), "v1.36", &mut r);
    assert_eq!(
        r.failures,
        vec!["namespaces overriding the Pod Security pin v1.36: alpha (v1.24), zeta (latest)"]
    );
    assert!(
        r.notes.is_empty(),
        "with an override present, the reassuring note is withheld"
    );
}

#[test]
fn a_pin_matching_the_nodes_is_noted() {
    let ns = json!({"items": [{"metadata": {"name": "a", "labels": {
        "pod-security.kubernetes.io/enforce": "restricted"}}}]});
    let mut r = Report::default();
    check_pod_security_version(
        &ns,
        &nodes(&["v1.36.4+k0s", "v1.36.4+k0s"]),
        "v1.36",
        &mut r,
    );
    assert!(r.failures.is_empty());
    assert_eq!(
        r.notes,
        vec!["pod security version: pinned to v1.36, nodes run v1.36"]
    );
}

#[test]
fn a_pin_BEHIND_the_nodes_is_a_note_not_a_failure() {
    // A lagging pin is a decision. warn/audit at latest are already reporting
    // what the newer standard would refuse; the note keeps the decision open.
    let ns = json!({"items": []});
    let mut r = Report::default();
    check_pod_security_version(
        &ns,
        &nodes(&["v1.36.4+k0s", "v1.37.0+k0s"]),
        "v1.36",
        &mut r,
    );
    assert!(r.failures.is_empty());
    assert_eq!(
        r.notes,
        vec![
            "pod security version: pinned to v1.36, nodes run v1.37; warn and audit report what v1.37 would refuse"
        ]
    );
}

#[test]
fn unreadable_node_versions_still_name_the_pin() {
    let mut r = Report::default();
    check_pod_security_version(&json!({"items": []}), &json!({}), "v1.36", &mut r);
    assert_eq!(r.notes, vec!["pod security version: pinned to v1.36"]);
}

// ───────────────────────────────────────────────────────── default deny

#[test]
fn a_policy_counts_only_with_an_empty_selector_and_BOTH_directions() {
    // The whole point of the check. An ingress-only policy leaves egress wide
    // open, which is the half that matters for exfiltration; a policy with a
    // podSelector catches some pods and not others.
    let ns = json!({"items": [
        {"metadata": {"name": "good"}},
        {"metadata": {"name": "ingress-only"}},
        {"metadata": {"name": "selective"}},
    ]});
    let np = json!({"items": [
        {"metadata": {"namespace": "good"},
         "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}},
        {"metadata": {"namespace": "ingress-only"},
         "spec": {"podSelector": {}, "policyTypes": ["Ingress"]}},
        {"metadata": {"namespace": "selective"},
         "spec": {"podSelector": {"matchLabels": {"app": "x"}},
                  "policyTypes": ["Ingress", "Egress"]}},
    ]});
    let mut r = Report::default();
    check_default_deny(&ns, &np, &mut r);
    assert_eq!(
        r.failures,
        vec!["namespaces with NO default-deny NetworkPolicy: ingress-only, selective"]
    );
}

#[test]
fn the_exempt_namespace_is_not_reported_as_a_gap() {
    let ns = json!({"items": [{"metadata": {"name": "flux-system"}}]});
    let np = json!({"items": []});
    let mut r = Report::default();
    check_default_deny(&ns, &np, &mut r);
    assert!(
        r.failures.is_empty(),
        "flux-system is exempt with a recorded reason"
    );
    assert_eq!(r.notes, vec!["network policy: 0 namespaces default-deny"]);
}

#[test]
fn a_policy_with_rules_is_not_a_default_deny() {
    // Flux's own `allow-egress`: every pod, both directions, and it allows all
    // egress. Counting it is how posture reported a namespace as denied while
    // its egress was open (ADR-213).
    let ns = json!({"items": [
        {"metadata": {"name": "open-egress"}},
        {"metadata": {"name": "open-ingress"}},
        {"metadata": {"name": "empty-lists"}},
    ]});
    let np = json!({"items": [
        {"metadata": {"namespace": "open-egress"},
         "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"],
                  "egress": [{}], "ingress": [{"from": [{"podSelector": {}}]}]}},
        {"metadata": {"namespace": "open-ingress"},
         "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"],
                  "ingress": [{}]}},
        {"metadata": {"namespace": "empty-lists"},
         "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"],
                  "ingress": [], "egress": []}},
    ]});
    let mut r = Report::default();
    check_default_deny(&ns, &np, &mut r);
    assert_eq!(
        r.failures,
        vec!["namespaces with NO default-deny NetworkPolicy: open-egress, open-ingress"]
    );
}

// ───────────────────────────────────────────────────────── cluster-admin

#[test]
fn a_new_cluster_admin_subject_is_a_failure() {
    let b = json!({"items": [
        {"roleRef": {"name": "cluster-admin"},
         "subjects": [{"kind": "Group", "name": "system:masters"},
                      {"kind": "User", "name": "mallory"}]},
    ]});
    let mut r = Report::default();
    check_cluster_admin(&b, &mut r);
    assert_eq!(
        r.failures,
        vec!["UNEXPECTED cluster-admin subjects: User/mallory"]
    );
}

#[test]
fn a_subject_that_disappeared_is_a_NOTE_not_a_failure() {
    // It means the baseline is stale, not that the cluster is unsafe. Reporting
    // it as a failure would make the monitor cry wolf every time something was
    // legitimately removed.
    let b = json!({"items": [
        {"roleRef": {"name": "cluster-admin"},
         "subjects": [{"kind": "Group", "name": "system:masters"}]},
    ]});
    let mut r = Report::default();
    check_cluster_admin(&b, &mut r);
    assert!(r.failures.is_empty());
    assert!(
        r.notes
            .iter()
            .any(|n| n.starts_with("cluster-admin subjects removed since baseline: ")),
        "got {:?}",
        r.notes
    );
}

#[test]
fn bindings_to_other_roles_are_ignored_entirely() {
    let b = json!({"items": [
        {"roleRef": {"name": "view"},
         "subjects": [{"kind": "User", "name": "someone"}]},
    ]});
    let mut r = Report::default();
    check_cluster_admin(&b, &mut r);
    assert!(
        r.failures.is_empty(),
        "a `view` binding is not a cluster-admin finding"
    );
}

// ───────────────────────────────────────────────── admission policies

#[test]
fn a_binding_downgraded_from_Deny_to_Warn_is_caught() {
    // ADR-068: invisible in `kubectl get`, and silently turns a guardrail into
    // a log line. This is the entire reason the check inspects
    // validationActions rather than just counting policies.
    let pol = json!({"items": [
        {"metadata": {"name": "require-pss-labels"}},
        {"metadata": {"name": "workload-hygiene"}},
        {"metadata": {"name": "pss-loosening-is-platform-only"}},
        {"metadata": {"name": "client-cert-lifetime"}},
    ]});
    let bind = json!({"items": [
        {"spec": {"policyName": "require-pss-labels", "validationActions": ["Warn"]}},
        {"spec": {"policyName": "workload-hygiene", "validationActions": ["Warn"]}},
        {"spec": {"policyName": "pss-loosening-is-platform-only", "validationActions": ["Warn"]}},
        {"spec": {"policyName": "client-cert-lifetime", "validationActions": ["Warn"]}},
    ]});
    let mut r = Report::default();
    check_admission_policies(&pol, &bind, &mut r);
    assert_eq!(
        r.failures,
        vec!["no admission policy binding is set to Deny -- every guardrail has become advisory"]
    );
}

#[test]
fn a_missing_policy_is_named() {
    let pol = json!({"items": [{"metadata": {"name": "require-pss-labels"}}]});
    let bind = json!({"items": [
        {"spec": {"policyName": "require-pss-labels", "validationActions": ["Deny"]}},
    ]});
    let mut r = Report::default();
    check_admission_policies(&pol, &bind, &mut r);
    assert_eq!(
        r.failures,
        vec![
            "admission policies MISSING: client-cert-lifetime, pss-loosening-is-platform-only, workload-hygiene"
        ]
    );
    assert!(
        r.notes.is_empty(),
        "with a policy missing, the reassuring note must be withheld"
    );
}

#[test]
fn all_present_and_denying_produces_the_note() {
    let pol = json!({"items": [
        {"metadata": {"name": "require-pss-labels"}},
        {"metadata": {"name": "workload-hygiene"}},
        {"metadata": {"name": "pss-loosening-is-platform-only"}},
        {"metadata": {"name": "client-cert-lifetime"}},
    ]});
    let bind = json!({"items": [
        {"spec": {"policyName": "require-pss-labels", "validationActions": ["Deny"]}},
        {"spec": {"policyName": "workload-hygiene", "validationActions": ["Deny", "Audit"]}},
        {"spec": {"policyName": "pss-loosening-is-platform-only", "validationActions": ["Deny"]}},
        {"spec": {"policyName": "client-cert-lifetime", "validationActions": ["Deny"]}},
    ]});
    let mut r = Report::default();
    check_admission_policies(&pol, &bind, &mut r);
    assert!(r.failures.is_empty());
    assert_eq!(r.notes, vec!["admission: 4 policies, 4 enforcing Deny"]);
}

// ───────────────────────────────────────────────────────── robustness

#[test]
fn a_response_with_no_items_yields_nothing_rather_than_panicking() {
    // A check that crashes must not hide the others — the reason the Python
    // wraps every call in try/except. Here it is structural instead.
    let empty = json!({});
    let mut r = Report::default();
    check_pod_security(&empty, &mut r);
    check_cluster_admin(&empty, &mut r);
    check_admission_policies(&empty, &empty, &mut r);
    check_default_deny(&empty, &empty, &mut r);
    // No panic is the assertion. Findings are whatever empty input implies.
}

// ───────────────────────────────────────────────────────────────── flux

#[test]
fn a_kustomization_merely_reconciling_is_a_NOTE_not_a_failure() {
    // Directly earned: a check that fired on Ready!=True reported a failure
    // whenever it ran mid-reconcile, which is normal operation. A daily false
    // alarm is how an alert gets ignored.
    let k = json!({"items": [
        {"metadata": {"name": "apps"},
         "status": {"conditions": [
            {"type": "Ready", "status": "False", "reason": "Progressing"}]}},
    ]});
    let mut r = Report::default();
    check_flux(&k, &mut r);
    assert!(r.failures.is_empty(), "progressing is not broken");
    // ONE line. The port first copied the Python's two (a per-item note plus
    // the summary), and every mid-rollout run then published more
    // "invariants" than the platform has: 22 of 22 instead of 19.
    assert_eq!(
        r.notes,
        vec!["flux: 1 kustomizations reconciling (1 mid-reconcile: apps (Progressing))"]
    );
}

#[test]
fn the_flux_check_is_ONE_invariant_in_every_state() {
    // The published count is lines. Whatever Flux is doing, this check must
    // contribute exactly one, or the count moves with the weather.
    let k = |states: &[(&str, &str, &str)]| {
        json!({"items": states.iter().map(|(n, s, why)| json!({
            "metadata": {"name": n},
            "status": {"conditions": [{"type": "Ready", "status": s, "reason": why}]}
        })).collect::<Vec<_>>()})
    };
    let cases = [
        k(&[
            ("a", "True", "ReconciliationSucceeded"),
            ("b", "True", "ReconciliationSucceeded"),
        ]),
        k(&[
            ("a", "False", "DependencyNotReady"),
            ("b", "False", "DependencyNotReady"),
        ]),
        k(&[
            ("a", "False", "ReconciliationFailed"),
            ("b", "False", "Progressing"),
        ]),
        k(&[
            ("a", "Unknown", "Progressing"),
            ("b", "True", "ReconciliationSucceeded"),
        ]),
    ];
    for c in &cases {
        let mut r = Report::default();
        check_flux(c, &mut r);
        assert_eq!(r.notes.len() + r.failures.len(), 1, "{c}");
    }
}

#[test]
fn DependencyNotReady_is_tolerated_because_it_is_ordinary_ordering() {
    // Seen for real: `apps` waits on `infrastructure-config` every reconcile.
    let k = json!({"items": [
        {"metadata": {"name": "apps"},
         "status": {"conditions": [
            {"type": "Ready", "status": "False", "reason": "DependencyNotReady"}]}},
    ]});
    let mut r = Report::default();
    check_flux(&k, &mut r);
    assert!(r.failures.is_empty());
}

#[test]
fn a_terminal_flux_failure_IS_reported() {
    let k = json!({"items": [
        {"metadata": {"name": "apps"},
         "status": {"conditions": [
            {"type": "Ready", "status": "False", "reason": "ReconciliationFailed"}]}},
    ]});
    let mut r = Report::default();
    check_flux(&k, &mut r);
    assert_eq!(
        r.failures,
        vec!["Flux Kustomizations not Ready: apps (ReconciliationFailed)"]
    );
}

#[test]
fn a_MISSING_Ready_condition_is_a_failure_because_absent_is_not_healthy() {
    // The distinction the docstring insists on. A Kustomization that never
    // started has no Ready condition at all, and treating that as fine is
    // exactly how it stays unnoticed.
    let k = json!({"items": [{"metadata": {"name": "apps"}, "status": {}}]});
    let mut r = Report::default();
    check_flux(&k, &mut r);
    assert_eq!(
        r.failures,
        vec!["Flux Kustomizations not Ready: apps (no Ready condition)"]
    );
}

// ────────────────────────────────────────────────────────── credentials

#[test]
fn an_externalsecret_that_stopped_syncing_is_named() {
    // It keeps working until the value is rotated, so the failure is invisible
    // right up until it is urgent.
    let e = json!({"items": [
        {"metadata": {"namespace": "wanderer", "name": "ok"},
         "status": {"conditions": [{"type": "Ready", "status": "True"}]}},
        {"metadata": {"namespace": "wanderer", "name": "stale"},
         "status": {"conditions": [{"type": "Ready", "status": "False"}]}},
    ]});
    let mut r = Report::default();
    check_credentials(&e, &mut r);
    assert_eq!(
        r.failures,
        vec!["ExternalSecrets not syncing (the Secret may still look fine): wanderer/stale"]
    );
}

#[test]
fn an_externalsecret_with_no_conditions_at_all_counts_as_stale() {
    let e = json!({"items": [{"metadata": {"namespace": "ns", "name": "new"}}]});
    let mut r = Report::default();
    check_credentials(&e, &mut r);
    assert_eq!(
        r.failures.len(),
        1,
        "no conditions is not the same as Ready"
    );
}

// ──────────────────────────────────────────────────────────── jit grant

/// 2026-09-10T12:00:00Z as a unix timestamp — the "now" every case below uses.
///
/// COMPUTED, not typed from memory. The first version of this line was
/// 1_788_004_800, which is 2026-08-29 — twelve days out, and it put every
/// "expired" fixture in the FUTURE. Only one test caught it. Verify with:
///   python3 -c "import datetime as dt; \
///     print(int(dt.datetime.fromisoformat('2026-09-10T12:00:00+00:00').timestamp()))"
const NOW: i64 = 1_789_041_600;

#[test]
fn no_binding_at_all_is_the_healthy_ordinary_case() {
    // kubectl exits non-zero for "not found", which is why this check cannot
    // use the shared query helper: that would record a kubectl failure for the
    // most common and most desirable state.
    let mut r = Report::default();
    check_no_standing_grant(None, NOW, &mut r);
    assert!(r.failures.is_empty());
    assert_eq!(r.notes, vec!["jit grant: none outstanding"]);
}

#[test]
fn a_grant_with_NO_expiry_annotation_is_standing_cluster_admin() {
    // The entire point of the check. A binding without an expiry is permanent
    // privilege wearing the name of a temporary one.
    let b = json!({"metadata": {"name": "jit-platform-admin", "annotations": {}}});
    let mut r = Report::default();
    check_no_standing_grant(Some(&b), NOW, &mut r);
    assert_eq!(
        r.failures,
        vec!["a jit-platform-admin grant exists with NO expiry annotation"]
    );
}

#[test]
fn a_live_grant_is_reported_as_a_note_with_its_expiry() {
    let b = json!({"metadata": {"annotations":
        {"jit.bradpenney.io/expires-at": "2026-09-10T13:00:00Z"}}});
    let mut r = Report::default();
    check_no_standing_grant(Some(&b), NOW, &mut r);
    assert!(r.failures.is_empty());
    assert_eq!(
        r.notes,
        vec!["jit grant: outstanding, expires 2026-09-10T13:00:00Z"]
    );
}

#[test]
fn a_grant_just_past_expiry_is_tolerated_because_the_reaper_is_a_cronjob() {
    // 4 minutes over. The reaper runs on a schedule, so there is always a gap
    // between expiry and removal; firing on it would page for normal operation.
    let b = json!({"metadata": {"annotations":
        {"jit.bradpenney.io/expires-at": "2026-09-10T11:56:00Z"}}});
    let mut r = Report::default();
    check_no_standing_grant(Some(&b), NOW, &mut r);
    assert!(r.failures.is_empty(), "4 minutes over must not page");
}

#[test]
fn a_grant_well_past_expiry_means_the_reaper_is_NOT_running() {
    // 10 minutes over, past the 5-minute grace.
    let b = json!({"metadata": {"annotations":
        {"jit.bradpenney.io/expires-at": "2026-09-10T11:50:00Z"}}});
    let mut r = Report::default();
    check_no_standing_grant(Some(&b), NOW, &mut r);
    assert_eq!(
        r.failures,
        vec![
            "jit grant EXPIRED at 2026-09-10T11:50:00Z and is still present -- the reaper is not running"
        ]
    );
}

#[test]
fn an_unparseable_expiry_is_never_treated_as_healthy() {
    // The Python reaches this as an unhandled exception caught by main()'s
    // wrapper — a different message, same refusal. Calling an expiry we cannot
    // read "fine" is the one outcome neither implementation permits.
    let b = json!({"metadata": {"annotations":
        {"jit.bradpenney.io/expires-at": "not-a-timestamp"}}});
    let mut r = Report::default();
    check_no_standing_grant(Some(&b), NOW, &mut r);
    assert_eq!(r.failures.len(), 1);
    assert!(r.notes.is_empty());
}

// ─────────────────────────────────────────────────────── host units

// ───────────────────────────────────── the standing jit-admins binding (ADR-214)

fn jit_group(subjects: serde_json::Value, role: &str) -> serde_json::Value {
    json!({"metadata": {"name": "jit-admins"}, "subjects": subjects,
           "roleRef": {"kind": "ClusterRole", "name": role}})
}

#[test]
fn the_jit_group_binding_holds_when_it_names_the_group_alone() {
    let b = jit_group(
        json!([{"kind": "Group", "name": "jit-admins"}]),
        "platform-admin",
    );
    let mut r = Report::default();
    check_jit_group_binding(Some(&b), &mut r);
    assert!(r.failures.is_empty());
    assert_eq!(
        r.notes,
        vec!["jit-admins binding: the group only, to platform-admin"]
    );
}

#[test]
fn a_person_added_to_the_jit_group_binding_is_standing_admin() {
    let b = jit_group(
        json!([{"kind": "Group", "name": "jit-admins"}, {"kind": "User", "name": "brad"}]),
        "platform-admin",
    );
    let mut r = Report::default();
    check_jit_group_binding(Some(&b), &mut r);
    assert_eq!(
        r.failures,
        vec![
            "the jit-admins binding names Group/jit-admins, User/brad -- anything but Group/jit-admins is standing admin"
        ]
    );
}

#[test]
fn the_jit_group_binding_widened_to_another_role_fails() {
    let b = jit_group(
        json!([{"kind": "Group", "name": "jit-admins"}]),
        "cluster-admin",
    );
    let mut r = Report::default();
    check_jit_group_binding(Some(&b), &mut r);
    assert_eq!(
        r.failures,
        vec!["the jit-admins binding grants \"cluster-admin\", not platform-admin"]
    );
}

#[test]
fn no_jit_group_binding_is_a_note_not_a_failure() {
    let mut r = Report::default();
    check_jit_group_binding(None, &mut r);
    assert!(r.failures.is_empty());
    assert_eq!(
        r.notes,
        vec!["jit-admins binding: absent, so no grant can be used"]
    );
}

use substrate_core::posture::SystemdState;

#[test]
fn a_failed_watched_unit_is_named_with_when_it_failed() {
    let st = SystemdState {
        system_status: "degraded".into(),
        failed_watched: vec![(
            "hypervisor-update.service".into(),
            "Thu 2026-09-10 03:40:10 ADT".into(),
        )],
        all_failed: vec!["hypervisor-update.service".into()],
    };
    let mut r = Report::default();
    check_failed_units(&st, &mut r);
    assert_eq!(
        r.failures,
        vec![
            "systemd unit hypervisor-update.service is FAILED (since Thu 2026-09-10 03:40:10 ADT)"
        ]
    );
    assert!(
        r.notes.is_empty(),
        "the reassuring note must be withheld when a watched unit is failed"
    );
}

#[test]
fn a_missing_timestamp_says_unknown_rather_than_printing_nothing() {
    let st = SystemdState {
        system_status: "running".into(),
        failed_watched: vec![("auto-roll.service".into(), String::new())],
        all_failed: vec![],
    };
    let mut r = Report::default();
    check_failed_units(&st, &mut r);
    assert_eq!(
        r.failures,
        vec!["systemd unit auto-roll.service is FAILED (since unknown)"]
    );
}

#[test]
fn a_degraded_system_reports_UNWATCHED_failures_as_a_failure_not_a_note() {
    // This previously recorded them as a note, so a run could print "all
    // invariants hold" while systemd sat degraded — a contradiction that
    // teaches the reader to distrust the summary line.
    let st = SystemdState {
        system_status: "degraded".into(),
        failed_watched: vec![],
        all_failed: vec!["something-else.service".into()],
    };
    let mut r = Report::default();
    check_failed_units(&st, &mut r);
    assert_eq!(
        r.failures,
        vec!["systemd is degraded; failed units not on the watch list: something-else.service"]
    );
}

#[test]
fn posture_check_itself_is_NOT_watched_because_watching_yourself_deadlocks() {
    // One failure marks the unit failed; the next run then fails BECAUSE it is
    // failed, and it can never clear — a unit only leaves the failed state by
    // succeeding. Found by running it while it was in exactly that state.
    assert!(
        !WATCHED_UNITS.contains(&"posture-check.service"),
        "adding posture-check.service to the watch list creates a deadlock"
    );
}

#[test]
fn a_healthy_host_produces_the_summary_note() {
    let st = SystemdState {
        system_status: "running".into(),
        failed_watched: vec![],
        all_failed: vec![],
    };
    let mut r = Report::default();
    check_failed_units(&st, &mut r);
    assert!(r.failures.is_empty());
    assert_eq!(r.notes, vec!["host units: 9 watched, none failed"]);
}

#[test]
fn only_the_first_five_unwatched_failures_are_listed() {
    // An unbounded list turns one bad boot into a wall of text that buries
    // every other finding.
    let st = SystemdState {
        system_status: "degraded".into(),
        failed_watched: vec![],
        all_failed: (1..=9).map(|i| format!("u{i}.service")).collect(),
    };
    let mut r = Report::default();
    check_failed_units(&st, &mut r);
    assert_eq!(r.failures.len(), 1);
    assert_eq!(
        r.failures[0].matches(".service").count(),
        5,
        "the list must be truncated to five"
    );
}

// ────────────────────────────────────────────────────────────── selinux

use substrate_core::posture::SelinuxProbe;

fn probe(label: &str, out: Option<&str>) -> SelinuxProbe {
    SelinuxProbe {
        label: label.into(),
        output: out.map(str::to_string),
    }
}

#[test]
fn enforcing_with_zero_permissive_domains_is_the_healthy_answer() {
    let mut r = Report::default();
    check_selinux(&[probe("this host", Some("Enforcing\n0\n"))], &mut r);
    assert!(r.failures.is_empty());
    assert_eq!(
        r.notes,
        vec!["selinux: this host enforcing, no permissive domains"]
    );
}

#[test]
fn permissive_MODE_is_a_failure() {
    let mut r = Report::default();
    check_selinux(&[probe("this host", Some("Permissive\n0\n"))], &mut r);
    assert_eq!(
        r.failures,
        vec!["selinux: this host is Permissive, expected Enforcing"]
    );
}

#[test]
fn enforcing_with_a_permissive_DOMAIN_is_still_a_failure() {
    // The property is not the mode. A host can report Enforcing while a
    // `semanage permissive -a` added to work around one awkward denial quietly
    // opts that domain out of the entire control — which is precisely the drift
    // this check exists to catch, and which the mode alone cannot see.
    let mut r = Report::default();
    check_selinux(&[probe("this host", Some("Enforcing\n2\n"))], &mut r);
    assert_eq!(r.failures.len(), 1);
    assert!(
        r.failures[0].contains("2 domain(s) are permissive"),
        "got {:?}",
        r.failures
    );
    assert!(r.notes.is_empty());
}

#[test]
fn an_unreachable_host_is_INFORMATION_saying_it_was_not_checked() {
    // Unreachable is not evidence the control is broken — but it is not
    // evidence it holds either. Reporting it as a failure would page on a
    // transient ssh blip; reporting it as a note would COUNT it as held
    // (bug-174). It is neither.
    let mut r = Report::default();
    check_selinux(&[probe("192.168.2.101", None)], &mut r);
    assert!(r.failures.is_empty());
    assert!(r.notes.is_empty(), "nothing was asserted: {:?}", r.notes);
    assert_eq!(
        r.info,
        vec!["selinux: 192.168.2.101 unreachable, not checked"]
    );
}

#[test]
fn empty_output_counts_as_unreachable_not_as_a_mode_of_question_mark() {
    // A host that answers with nothing must not be reported as
    // `is ?, expected Enforcing` — that reads as a real finding about SELinux
    // when it is actually a broken probe.
    let mut r = Report::default();
    check_selinux(&[probe("peer", Some("   \n"))], &mut r);
    assert!(r.failures.is_empty());
    assert!(r.notes.is_empty());
    assert_eq!(r.info, vec!["selinux: peer unreachable, not checked"]);
}

#[test]
fn a_non_numeric_permissive_count_does_not_manufacture_a_failure() {
    let mut r = Report::default();
    check_selinux(&[probe("this host", Some("Enforcing\nnope\n"))], &mut r);
    assert!(r.failures.is_empty(), "an unparseable count reads as zero");
}

#[test]
fn both_hosts_are_reported_independently() {
    let mut r = Report::default();
    check_selinux(
        &[
            probe("this host", Some("Enforcing\n0")),
            probe("192.168.2.101", Some("Permissive\n0")),
        ],
        &mut r,
    );
    assert_eq!(r.notes.len(), 1);
    assert_eq!(
        r.failures.len(),
        1,
        "one healthy host must not mask the other"
    );
}

// ──────────────────────────────────────────────────────── peer units

use substrate_core::posture::PeerUnitState;

fn peer(state: Option<&str>) -> PeerUnitState {
    PeerUnitState {
        label: "192.168.2.101".into(),
        unit: "hypervisor-update.service".into(),
        state: state.map(str::to_string),
    }
}

#[test]
fn a_failed_peer_unit_is_a_failure() {
    // The fault this exists for: server2's hypervisor-update aborted nightly
    // for days with nothing on that host able to report it.
    let mut r = Report::default();
    check_peer_units(&[peer(Some("failed"))], &mut r);
    assert_eq!(
        r.failures,
        vec!["peer 192.168.2.101: hypervisor-update.service is FAILED"]
    );
}

#[test]
fn an_unreachable_peer_is_information_not_a_failure_and_not_held() {
    // Do not fail the whole check because a host is briefly rebooting — which
    // is a state the nightly maintenance puts it in ON PURPOSE. And do not
    // count it either (bug-174).
    let mut r = Report::default();
    check_peer_units(&[peer(None)], &mut r);
    assert!(r.failures.is_empty());
    assert!(r.notes.is_empty());
    assert_eq!(
        r.info,
        vec!["peer 192.168.2.101: unreachable, hypervisor-update.service not checked"]
    );
}

#[test]
fn an_empty_answer_is_treated_as_unreachable_not_as_healthy() {
    let mut r = Report::default();
    check_peer_units(&[peer(Some("  \n"))], &mut r);
    assert!(r.failures.is_empty() && r.notes.is_empty());
    assert!(r.info[0].contains("unreachable"), "got {:?}", r.info);
}

#[test]
fn any_other_state_is_reported_verbatim() {
    // `inactive` is the healthy resting state for a oneshot unit between runs.
    let mut r = Report::default();
    check_peer_units(&[peer(Some("inactive"))], &mut r);
    assert!(r.failures.is_empty());
    assert_eq!(
        r.notes,
        vec!["peer 192.168.2.101: hypervisor-update.service inactive"]
    );
}

// ─────────────────────────────────────────────────────── origin lock

use substrate_core::posture::OriginProbe;

#[test]
fn a_direct_connection_that_ANSWERS_is_the_lock_being_broken() {
    // The single most consequential finding in the file: someone can reach the
    // ingress without passing the edge allowlist. 200 here is the failure.
    let p = OriginProbe {
        hostname_configured: true,
        edge: Some("203.0.113.10".into()),
        through: "200".into(),
        direct: Some("200".into()),
    };
    let mut r = Report::default();
    check_origin_lock(&p, &mut r);
    assert_eq!(r.failures.len(), 1);
    assert!(
        r.failures[0].starts_with("ORIGIN LOCK BROKEN"),
        "got {:?}",
        r.failures
    );
}

#[test]
fn a_refused_direct_connection_is_the_HEALTHY_answer() {
    // 000 means the connection never completed. Inverted from every other
    // check in this file, and the reason the probe records a raw status rather
    // than a boolean someone could read the wrong way round.
    let p = OriginProbe {
        hostname_configured: true,
        edge: Some("203.0.113.10".into()),
        through: "200".into(),
        direct: Some("000".into()),
    };
    let mut r = Report::default();
    check_origin_lock(&p, &mut r);
    assert!(r.failures.is_empty());
    assert!(
        r.notes
            .contains(&"origin lock: direct bypass refused (000)".to_string())
    );
}

#[test]
fn the_public_site_not_returning_200_is_a_failure() {
    let p = OriginProbe {
        hostname_configured: true,
        edge: Some("203.0.113.10".into()),
        through: "503".into(),
        direct: Some("000".into()),
    };
    let mut r = Report::default();
    check_origin_lock(&p, &mut r);
    assert!(
        r.failures
            .iter()
            .any(|f| f.contains("returned 503, expected 200"))
    );
}

#[test]
fn an_unconfigured_hostname_is_NOT_ASSERTED_rather_than_failing_or_holding() {
    // A site without a public hostname must not report a broken origin lock —
    // that is a configuration absence, not a security finding. Nor may it
    // report a held one: a stranger's "N of N" must count only what was
    // asserted (ADR-199).
    let p = OriginProbe::default();
    let mut r = Report::default();
    check_origin_lock(&p, &mut r);
    assert!(r.failures.is_empty() && r.notes.is_empty());
    assert_eq!(
        r.info,
        vec!["origin lock: no public_hostname configured, not asserted"]
    );
}

#[test]
fn a_configured_hostname_with_no_origin_still_checks_the_public_side() {
    let p = OriginProbe {
        hostname_configured: true,
        edge: Some("203.0.113.10".into()),
        through: "200".into(),
        direct: None,
    };
    let mut r = Report::default();
    check_origin_lock(&p, &mut r);
    assert!(r.failures.is_empty());
    assert_eq!(
        r.notes.len(),
        1,
        "the public 200 is the only thing asserted"
    );
    assert_eq!(
        r.info,
        vec!["origin lock: no origin_ip configured, bypass not asserted"]
    );
}

#[test]
fn no_public_answer_means_the_cloudflare_path_was_not_probed_and_that_FAILS() {
    // The host's own resolver answers the ingress's LAN address under
    // split-horizon (ADR-187); a probe that used it would pass without ever
    // touching Cloudflare. So the probe pins to a public answer, and having
    // none is a check that could not see — which must fail, not pass.
    let p = OriginProbe {
        hostname_configured: true,
        edge: None,
        through: String::new(),
        direct: Some("000".into()),
    };
    let mut r = Report::default();
    check_origin_lock(&p, &mut r);
    assert_eq!(r.failures.len(), 1);
    assert!(r.failures[0].contains("NOT probed"), "got {:?}", r.failures);
}

#[test]
fn an_empty_direct_status_reads_as_no_response_not_as_blank() {
    let p = OriginProbe {
        hostname_configured: true,
        edge: Some("203.0.113.10".into()),
        through: "200".into(),
        direct: Some(String::new()),
    };
    let mut r = Report::default();
    check_origin_lock(&p, &mut r);
    assert!(
        r.notes.iter().any(|n| n.contains("(no response)")),
        "got {:?}",
        r.notes
    );
}

// ───────────────────────────────────────────────────── supply chain

#[test]
fn removing_spec_verify_entirely_is_the_loudest_finding() {
    // Flux keeps reconciling perfectly without it — the failure is invisible by
    // construction, which is why an external assertion exists at all.
    let o = json!({"spec": {}, "status": {"conditions": []}});
    let mut r = Report::default();
    check_source_verified(&o, &mut r);
    assert_eq!(r.failures.len(), 1);
    assert!(r.failures[0].contains("NO LONGER signature-verified"));
}

#[test]
fn verification_without_matchOIDCIdentity_would_accept_anyones_signature() {
    // Weaker than it looks, and it reads as "verification: on" in every UI.
    // cosign with no identity match accepts any valid Sigstore signature.
    let o = json!({"spec": {"verify": {"provider": "cosign"}},
                   "status": {"conditions": [
                       {"type": "SourceVerified", "status": "True"}]}});
    let mut r = Report::default();
    check_source_verified(&o, &mut r);
    assert_eq!(r.failures.len(), 1);
    assert!(
        r.failures[0].contains("matchOIDCIdentity"),
        "got {:?}",
        r.failures
    );
    assert!(
        r.notes.is_empty(),
        "a passing SourceVerified must not excuse a missing identity match"
    );
}

#[test]
fn an_empty_matchOIDCIdentity_list_counts_as_absent() {
    // `matchOIDCIdentity: []` satisfies a key-exists check while constraining
    // nothing — the shape of a control that is present and matches everyone.
    let o = json!({"spec": {"verify": {"matchOIDCIdentity": []}},
                   "status": {"conditions": [
                       {"type": "SourceVerified", "status": "True"}]}});
    let mut r = Report::default();
    check_source_verified(&o, &mut r);
    assert_eq!(r.failures.len(), 1);
    assert!(r.failures[0].contains("matchOIDCIdentity"));
}

#[test]
fn a_configured_but_FAILING_verification_reports_its_message() {
    let o = json!({"spec": {"verify": {"matchOIDCIdentity": [{"issuer": "x"}]}},
                   "status": {"conditions": [
                       {"type": "SourceVerified", "status": "False",
                        "message": "no matching signatures"}]}});
    let mut r = Report::default();
    check_source_verified(&o, &mut r);
    assert_eq!(
        r.failures,
        vec!["artifact signature NOT verified: no matching signatures"]
    );
}

#[test]
fn a_missing_SourceVerified_condition_is_not_treated_as_healthy() {
    let o = json!({"spec": {"verify": {"matchOIDCIdentity": [{"issuer": "x"}]}},
                   "status": {"conditions": []}});
    let mut r = Report::default();
    check_source_verified(&o, &mut r);
    assert_eq!(
        r.failures,
        vec!["artifact signature NOT verified: no SourceVerified condition"]
    );
}

#[test]
fn fully_configured_and_passing_produces_the_note() {
    let o = json!({"spec": {"verify": {"matchOIDCIdentity": [{"issuer": "x"}]}},
                   "status": {"conditions": [
                       {"type": "SourceVerified", "status": "True"}]}});
    let mut r = Report::default();
    check_source_verified(&o, &mut r);
    assert!(r.failures.is_empty());
    assert_eq!(
        r.notes,
        vec!["supply chain: artifact signature verified against the pinned identity"]
    );
}

// ──────────────────────────────────────────────────────────── firewall

use substrate_core::posture::FirewallProbe;

fn fw(leaked: Option<bool>, permitted: Option<bool>) -> FirewallProbe {
    FirewallProbe {
        port: 9100,
        what: "node_exporter".into(),
        allowed_label: "brad@10.0.0.5".into(),
        denied_label: "brad@10.0.0.9".into(),
        leaked,
        permitted,
    }
}

#[test]
fn a_port_reachable_from_a_NON_allowlisted_source_is_the_finding() {
    // The defect that earned this check: `accept` rich rules layered on top of
    // an already-open 1025-65535 range restricted nothing, and every other
    // check passed throughout because none of them asked whether a refusal
    // actually refuses.
    let mut r = Report::default();
    check_firewall_restrictions(Some(&[fw(Some(true), None)]), &mut r);
    assert_eq!(r.failures.len(), 1);
    assert!(
        r.failures[0].contains("is NOT allow-listed"),
        "got {:?}",
        r.failures
    );
    assert!(
        r.notes.is_empty(),
        "a leaking port must not be counted as checked"
    );
}

#[test]
fn a_port_REFUSED_for_a_source_that_must_reach_it_is_also_a_failure() {
    // Both directions. A firewall that blocks everything is not correct — it is
    // broken where nobody looks until a scrape quietly stops arriving.
    let mut r = Report::default();
    check_firewall_restrictions(Some(&[fw(Some(false), Some(false))]), &mut r);
    assert_eq!(r.failures.len(), 1);
    assert!(
        r.failures[0].contains("MUST reach it"),
        "got {:?}",
        r.failures
    );
}

#[test]
fn correctly_denied_and_correctly_permitted_counts_as_checked() {
    let mut r = Report::default();
    check_firewall_restrictions(Some(&[fw(Some(false), Some(true))]), &mut r);
    assert!(r.failures.is_empty());
    assert_eq!(
        r.notes,
        vec!["firewall: 1 port(s) refuse non-allow-listed sources"]
    );
}

#[test]
fn an_INCONCLUSIVE_probe_is_never_counted_as_a_pass() {
    // None means the prober could not be reached, so nothing was learned. The
    // dangerous reading is treating "no answer" as "correctly refused" — that
    // would report the control as verified on the strength of a broken probe.
    let mut r = Report::default();
    check_firewall_restrictions(Some(&[fw(None, None)]), &mut r);
    assert!(r.failures.is_empty());
    assert!(
        r.notes.is_empty(),
        "crucially NOT a 'ports refuse' summary: {:?}",
        r.notes
    );
    assert_eq!(
        r.info,
        vec!["firewall: 9100 not checked (brad@10.0.0.9 unreachable)"]
    );
}

/// permitted == None is "not probed": not a failure — and, since bug-211, not a
/// pass either. This test used to assert it COUNTED (`notes.len() == 1`), which
/// is how server2 published "2 port(s) refuse non-allow-listed sources" for two
/// ports it does not even serve, with the allowed side never reached. A refusal
/// proves nothing about an allow-list until the allowed source is seen to
/// connect; until then the port is information, uncounted (ADR-199).
#[test]
fn an_unprobed_permitted_side_is_information_not_a_pass_or_a_failure() {
    let mut r = Report::default();
    check_firewall_restrictions(Some(&[fw(Some(false), None)]), &mut r);
    assert!(r.failures.is_empty(), "not probed is not a failure");
    assert!(
        r.notes.is_empty(),
        "not probed is not a pass either (bug-211)"
    );
    assert_eq!(r.info.len(), 1, "{:?}", r.info);
}

#[test]
fn incomplete_site_config_is_not_asserted_rather_than_failing_or_holding() {
    let mut r = Report::default();
    check_firewall_restrictions(None, &mut r);
    assert!(r.failures.is_empty() && r.notes.is_empty());
    assert_eq!(
        r.info,
        vec!["firewall: no peer or local address configured, not asserted"]
    );
}

#[test]
fn a_mix_reports_each_port_on_its_own_merits() {
    let probes = vec![
        fw(Some(false), Some(true)),
        FirewallProbe {
            port: 9428,
            what: "log ingest".into(),
            ..fw(Some(true), None)
        },
    ];
    let mut r = Report::default();
    check_firewall_restrictions(Some(&probes), &mut r);
    assert_eq!(r.failures.len(), 1, "the leak");
    assert_eq!(
        r.notes,
        vec!["firewall: 1 port(s) refuse non-allow-listed sources"],
        "the summary counts only the port that actually verified"
    );
}

// ──────────────────────────────────────────── peers are a list (ADR-199)

#[test]
fn the_same_port_probed_from_two_peers_is_still_one_port() {
    // With N peers every port is asked N times; the summary counts PORTS,
    // and says how many sources only when there is more than one.
    let from_second_peer = |p: FirewallProbe| FirewallProbe {
        denied_label: "brad@10.0.0.13".into(),
        ..p
    };
    let ingest = || FirewallProbe {
        port: 9428,
        what: "log ingest".into(),
        ..fw(Some(false), Some(true))
    };
    let probes = vec![
        fw(Some(false), Some(true)),
        ingest(),
        from_second_peer(fw(Some(false), Some(true))),
        from_second_peer(ingest()),
    ];
    let mut r = Report::default();
    check_firewall_restrictions(Some(&probes), &mut r);
    assert!(r.failures.is_empty());
    assert_eq!(
        r.notes,
        vec!["firewall: 2 port(s) refuse non-allow-listed sources, asked from 2 peers"]
    );
}

#[test]
fn one_peer_keeps_the_summary_text_unchanged() {
    let probes = vec![fw(Some(false), Some(true))];
    let mut r = Report::default();
    check_firewall_restrictions(Some(&probes), &mut r);
    assert_eq!(
        r.notes,
        vec!["firewall: 1 port(s) refuse non-allow-listed sources"]
    );
}

#[test]
fn no_peers_is_information_not_an_invariant() {
    use substrate_core::posture::note_no_peers;
    let mut r = Report::default();
    note_no_peers(&mut r);
    assert!(r.notes.is_empty() && r.failures.is_empty());
    assert_eq!(r.info.len(), 1);
    // And the published document never counts it.
    let doc = substrate_core::status::Document::from_report(&r, "2026-09-16T00:00:00Z", "0.2.6");
    assert_eq!((doc.invariants, doc.held), (0, 0));
    assert!(doc.lines.is_empty());
}

#[test]
fn a_one_host_site_counts_only_what_it_asserted() {
    // ADR-199 item 3: a stranger's strip must read "N of N" for the N things
    // that were actually asserted — never padded by hosts that could not be
    // reached, checks that were not configured, or peers that do not exist.
    use substrate_core::posture::{OriginProbe, note_no_peers};
    let mut r = Report::default();
    note_no_peers(&mut r);
    check_selinux(&[probe("this host", Some("Enforcing\n0\n"))], &mut r);
    check_peer_units(&[], &mut r);
    check_origin_lock(&OriginProbe::default(), &mut r);
    check_firewall_restrictions(None, &mut r);
    assert!(r.failures.is_empty());
    assert_eq!(
        r.notes,
        vec!["selinux: this host enforcing, no permissive domains"]
    );
    assert_eq!(r.info.len(), 3, "{:?}", r.info);
    let doc = substrate_core::status::Document::from_report(&r, "2026-09-16T00:00:00Z", "0.2.6");
    assert_eq!((doc.invariants, doc.held), (1, 1));
    assert_eq!(doc.lines.len(), 1);
}

// ───────────────────────────────────────────────────────── backup freshness

/// `2026-10-02T03:19:00Z` as seconds since the epoch, computed independently of
/// the parser under test so a wrong parser cannot agree with a wrong expectation.
const OCT_2_0319Z: i64 = 1_790_911_140;

fn backup(namespace: &str, cronjob: &str, max_age_hours: u32) -> BackupExpectation {
    BackupExpectation {
        namespace: namespace.into(),
        cronjob: cronjob.into(),
        max_age_hours,
    }
}

fn one_cronjob(namespace: &str, name: &str, last_success: Option<&str>) -> serde_json::Value {
    let mut status = json!({"lastScheduleTime": "2026-10-02T03:19:00Z"});
    if let Some(t) = last_success {
        status["lastSuccessfulTime"] = json!(t);
    }
    json!({"items": [{"metadata": {"name": name, "namespace": namespace}, "status": status}]})
}

#[test]
fn a_backup_that_succeeded_within_the_window_holds() {
    let cj = one_cronjob("etcd-backup", "etcd-snapshot", Some("2026-10-02T03:19:00Z"));
    let mut r = Report::default();
    // Eight hours later.
    check_backups_fresh(
        &cj,
        &[backup("etcd-backup", "etcd-snapshot", 26)],
        OCT_2_0319Z + 8 * 3600,
        &mut r,
    );
    assert_eq!(
        r.notes,
        ["backup etcd-backup/etcd-snapshot: last success 8.0h ago, within 26h"]
    );
    assert!(r.failures.is_empty());
}

#[test]
fn a_backup_past_its_window_fails() {
    let cj = one_cronjob("donetick", "donetick-backup", Some("2026-10-02T03:19:00Z"));
    let mut r = Report::default();
    check_backups_fresh(
        &cj,
        &[backup("donetick", "donetick-backup", 26)],
        OCT_2_0319Z + 27 * 3600,
        &mut r,
    );
    assert_eq!(
        r.failures,
        ["backup donetick/donetick-backup: last success 27.0h ago, over the 26h limit"]
    );
    assert!(
        r.notes.is_empty(),
        "a stale backup must not also be counted"
    );
}

/// The failure the check exists for: a CronJob that fires nightly and fails
/// nightly keeps a fresh `lastScheduleTime` forever. Both RWO backup CronJobs
/// ran for weeks in exactly this state without ever having worked.
#[test]
fn a_backup_that_has_only_ever_been_SCHEDULED_fails() {
    let cj = one_cronjob("wanderer", "wanderer-backup", None);
    let mut r = Report::default();
    check_backups_fresh(
        &cj,
        &[backup("wanderer", "wanderer-backup", 26)],
        OCT_2_0319Z,
        &mut r,
    );
    assert_eq!(
        r.failures,
        ["backup wanderer/wanderer-backup: has never recorded a successful run"]
    );
}

/// Deleting a backup must not be a way to stop being asked about it.
#[test]
fn a_declared_backup_missing_from_the_cluster_FAILS_rather_than_being_skipped() {
    let cj = one_cronjob("etcd-backup", "etcd-snapshot", Some("2026-10-02T03:19:00Z"));
    let mut r = Report::default();
    check_backups_fresh(
        &cj,
        &[backup("donetick", "donetick-backup", 26)],
        OCT_2_0319Z,
        &mut r,
    );
    assert_eq!(
        r.failures,
        ["backup donetick/donetick-backup: declared but no such CronJob in the cluster"]
    );
    assert!(r.notes.is_empty());
}

/// Same CronJob name in a different namespace is a different backup.
#[test]
fn the_namespace_is_part_of_the_identity() {
    let cj = one_cronjob("staging", "etcd-snapshot", Some("2026-10-02T03:19:00Z"));
    let mut r = Report::default();
    check_backups_fresh(
        &cj,
        &[backup("etcd-backup", "etcd-snapshot", 26)],
        OCT_2_0319Z,
        &mut r,
    );
    assert_eq!(
        r.failures,
        ["backup etcd-backup/etcd-snapshot: declared but no such CronJob in the cluster"]
    );
}

#[test]
fn an_unparsable_timestamp_is_reported_rather_than_treated_as_fresh() {
    let cj = one_cronjob("etcd-backup", "etcd-snapshot", Some("last Tuesday"));
    let mut r = Report::default();
    check_backups_fresh(
        &cj,
        &[backup("etcd-backup", "etcd-snapshot", 26)],
        OCT_2_0319Z,
        &mut r,
    );
    assert_eq!(
        r.failures,
        [
            "backup etcd-backup/etcd-snapshot: lastSuccessfulTime \"last Tuesday\" is not a timestamp"
        ]
    );
}

/// ADR-199: a line that cannot fail must never raise the number that holds.
#[test]
fn declaring_no_backups_is_information_not_an_invariant() {
    let mut r = Report::default();
    check_backups_fresh(&serde_json::Value::Null, &[], 0, &mut r);
    assert_eq!(r.info, ["backups: none declared, not asserted"]);
    assert!(
        r.notes.is_empty(),
        "nothing was proved, so nothing is counted"
    );
    assert!(r.failures.is_empty());
}

#[test]
fn each_declared_backup_is_counted_on_its_own_merits() {
    let cj = json!({"items": [
        {"metadata": {"name": "etcd-snapshot", "namespace": "etcd-backup"},
         "status": {"lastSuccessfulTime": "2026-10-02T03:19:00Z"}},
        {"metadata": {"name": "donetick-backup", "namespace": "donetick"},
         "status": {"lastSuccessfulTime": "2026-09-30T03:19:00Z"}},
    ]});
    let mut r = Report::default();
    check_backups_fresh(
        &cj,
        &[
            backup("etcd-backup", "etcd-snapshot", 26),
            backup("donetick", "donetick-backup", 26),
        ],
        OCT_2_0319Z + 3600,
        &mut r,
    );
    assert_eq!(r.notes.len(), 1, "the fresh one holds");
    assert_eq!(r.failures.len(), 1, "the two-day-old one does not");
}

// ───────────────────────────────────────────────── storage spans hypervisors

fn hv_nodes() -> serde_json::Value {
    let node = |n: &str, hv: &str| json!({"metadata": {"name": n, "labels": {"invariant-platform.io/hypervisor": hv}}});
    json!({"items": [node("a1", "hvA"), node("a2", "hvA"), node("b1", "hvB")]})
}

fn vol(name: &str, ns: &str, pvc: &str) -> serde_json::Value {
    json!({"metadata": {"name": name}, "status": {"kubernetesStatus": {"namespace": ns, "pvcName": pvc}}})
}

fn rep(volume: &str, node: &str, state: &str, failed_at: &str) -> serde_json::Value {
    json!({"spec": {"volumeName": volume, "nodeID": node, "failedAt": failed_at,
                    "diskID": format!("uuid-{node}"), "healthyAt": "2026-10-24T01:00:00Z"},
           "status": {"currentState": state}})
}

/// Longhorn's view: every node in `hv_nodes()` Ready, one Ready disk `uuid-<node>`.
fn lh() -> serde_json::Value {
    let n = |name: &str| {
        json!({"metadata": {"name": name}, "status": {
        "conditions": [{"type": "Ready", "status": "True", "lastTransitionTime": "2026-10-24T00:00:00Z"}],
        "diskStatus": {"d": {"diskUUID": format!("uuid-{name}"), "conditions": [{"type": "Ready", "status": "True"}]}}}})
    };
    json!({"items": [n("a1"), n("a2"), n("b1")]})
}

#[test]
fn every_volume_spanning_every_hypervisor_is_one_line() {
    let volumes = json!({"items": [vol("pvc-1", "app", "data"), vol("pvc-2", "app", "cache")]});
    let replicas = json!({"items": [
        rep("pvc-1", "a1", "running", ""), rep("pvc-1", "a2", "running", ""), rep("pvc-1", "b1", "running", ""),
        rep("pvc-2", "a1", "running", ""), rep("pvc-2", "b1", "running", ""),
    ]});
    let mut r = Report::default();
    check_replicas_span_hypervisors(&volumes, &replicas, &hv_nodes(), &lh(), &mut r);
    assert_eq!(
        r.notes,
        ["storage: 2 volume(s), each with a replica on every hypervisor (2)"]
    );
    assert!(r.failures.is_empty());
}

/// bug-200, as found: three replicas, three different NODES, one machine.
/// Per-node anti-affinity is satisfied and the volume is still one failure away
/// from gone.
#[test]
fn three_replicas_on_three_nodes_of_ONE_hypervisor_fails() {
    let volumes = json!({"items": [vol("pvc-1", "wanderer", "garmin-sync-state")]});
    let replicas = json!({"items": [
        rep("pvc-1", "a1", "running", ""), rep("pvc-1", "a2", "running", ""),
    ]});
    let mut r = Report::default();
    check_replicas_span_hypervisors(&volumes, &replicas, &hv_nodes(), &lh(), &mut r);
    assert_eq!(
        r.failures,
        [
            "storage wanderer/garmin-sync-state: replicas on 1 of 2 hypervisors, so losing one machine could lose this volume"
        ]
    );
    assert!(
        r.notes.is_empty(),
        "one short volume withholds the line for all of them"
    );
}

/// A detached volume's replicas are STOPPED, and its data is still on that disk.
#[test]
fn a_stopped_replica_still_counts() {
    let volumes = json!({"items": [vol("pvc-1", "app", "data")]});
    let replicas =
        json!({"items": [rep("pvc-1", "a1", "stopped", ""), rep("pvc-1", "b1", "stopped", "")]});
    let mut r = Report::default();
    check_replicas_span_hypervisors(&volumes, &replicas, &hv_nodes(), &lh(), &mut r);
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    assert_eq!(r.notes.len(), 1);
}

#[test]
fn a_FAILED_replica_does_not_count() {
    let volumes = json!({"items": [vol("pvc-1", "app", "data")]});
    let replicas = json!({"items": [
        rep("pvc-1", "a1", "running", ""), rep("pvc-1", "b1", "error", "2026-10-23T03:00:00Z"),
    ]});
    let mut r = Report::default();
    check_replicas_span_hypervisors(&volumes, &replicas, &hv_nodes(), &lh(), &mut r);
    assert_eq!(
        r.failures.len(),
        1,
        "the only copy on the second machine has failed"
    );
}

/// A replica left behind on a node that no longer exists is not a copy anyone
/// can read.
#[test]
fn a_replica_on_a_node_the_cluster_no_longer_has_does_not_count() {
    let volumes = json!({"items": [vol("pvc-1", "app", "data")]});
    let replicas =
        json!({"items": [rep("pvc-1", "a1", "running", ""), rep("pvc-1", "gone", "running", "")]});
    let mut r = Report::default();
    check_replicas_span_hypervisors(&volumes, &replicas, &hv_nodes(), &lh(), &mut r);
    assert_eq!(r.failures.len(), 1);
}

#[test]
fn a_volume_without_a_claim_is_named_by_its_own_name() {
    let volumes = json!({"items": [{"metadata": {"name": "pvc-orphan"}, "status": {}}]});
    let replicas = json!({"items": [rep("pvc-orphan", "a1", "running", "")]});
    let mut r = Report::default();
    check_replicas_span_hypervisors(&volumes, &replicas, &hv_nodes(), &lh(), &mut r);
    assert!(
        r.failures[0].starts_with("storage pvc-orphan: "),
        "{:?}",
        r.failures
    );
}

/// ADR-199: one machine has no second failure domain to assert.
#[test]
fn one_hypervisor_is_information_not_an_invariant() {
    let nodes = json!({"items": [{"metadata": {"name": "a1", "labels": {"invariant-platform.io/hypervisor": "hvA"}}}]});
    let volumes = json!({"items": [vol("pvc-1", "app", "data")]});
    let replicas = json!({"items": [rep("pvc-1", "a1", "running", "")]});
    let mut r = Report::default();
    check_replicas_span_hypervisors(&volumes, &replicas, &nodes, &lh(), &mut r);
    assert_eq!(
        r.info,
        ["storage spread: fewer than two hypervisors, not asserted"]
    );
    assert!(r.notes.is_empty() && r.failures.is_empty());
}

#[test]
fn no_volumes_is_information_not_an_invariant() {
    let mut r = Report::default();
    check_replicas_span_hypervisors(
        &json!({"items": []}),
        &json!({"items": []}),
        &hv_nodes(),
        &lh(),
        &mut r,
    );
    assert_eq!(r.info, ["storage spread: no volumes, not asserted"]);
    assert!(r.notes.is_empty());
}

/// The night this line shipped: two volumes had a replica on the second
/// machine that was still BUILDING. It is not a copy, so the volume does not
/// yet span both hypervisors.
#[test]
fn a_replica_still_building_does_not_count_as_a_copy() {
    let volumes = json!({"items": [vol("pvc-1", "donetick", "donetick-data")]});
    let mut building = rep("pvc-1", "b1", "running", "");
    building["spec"]["healthyAt"] = json!("");
    let replicas = json!({"items": [rep("pvc-1", "a1", "running", ""), building]});
    let mut r = Report::default();
    check_replicas_span_hypervisors(&volumes, &replicas, &hv_nodes(), &lh(), &mut r);
    assert_eq!(r.failures.len(), 1, "{:?}", r);
}

/// A record on a disk that no longer exists is not a copy either (bug-201).
#[test]
fn a_replica_recorded_against_a_destroyed_disk_does_not_count() {
    let volumes = json!({"items": [vol("pvc-1", "wanderer", "garmin-sync-state")]});
    let mut stale = rep("pvc-1", "b1", "stopped", "");
    stale["spec"]["diskID"] = json!("uuid-of-a-deleted-disk");
    let replicas = json!({"items": [rep("pvc-1", "a1", "stopped", ""), stale]});
    let mut r = Report::default();
    check_replicas_span_hypervisors(&volumes, &replicas, &hv_nodes(), &lh(), &mut r);
    assert_eq!(r.failures.len(), 1, "{:?}", r);
}

// ───────────────────────────────────────────────── client certificates

/// Both fixtures: CN=brad, notAfter 2027-03-15T00:00:00Z. jit.pem also carries
/// O=jit-admins. Generated with openssl, fixed dates, keys discarded.
const PLAIN_PEM: &str = include_str!("fixtures/client-certs/plain.pem");
const JIT_PEM: &str = include_str!("fixtures/client-certs/jit.pem");
const EXPIRES: i64 = 1_805_068_800; // 2027-03-15T00:00:00Z
const DAY: i64 = 86_400;

fn kubeconfig(users: &[(&str, &str)]) -> serde_json::Value {
    use base64::Engine as _;
    let users: Vec<_> = users
        .iter()
        .map(|(name, pem)| {
            json!({"name": name, "user": {
                "client-certificate-data": base64::engine::general_purpose::STANDARD.encode(pem),
                "client-key-data": "UkVEQUNURUQ="
            }})
        })
        .collect();
    json!({"users": users})
}

fn judge(kc: &serde_json::Value, now: i64) -> Report {
    let (certs, unreadable) = client_certs(kc);
    let mut r = Report::default();
    check_client_certs(&certs, &unreadable, now, &mut r);
    r
}

#[test]
fn a_certificate_is_read_for_its_CN_groups_and_expiry() {
    let (certs, unreadable) =
        client_certs(&kubeconfig(&[("brad", PLAIN_PEM), ("brad-jit", JIT_PEM)]));
    assert!(unreadable.is_empty());
    assert_eq!(certs[0].user, "brad");
    assert!(certs[0].groups.is_empty());
    assert_eq!(certs[0].not_after, EXPIRES);
    assert_eq!(certs[1].groups, vec!["jit-admins".to_string()]);
}

#[test]
fn a_certificate_with_more_than_two_weeks_left_holds() {
    let r = judge(&kubeconfig(&[("brad", PLAIN_PEM)]), EXPIRES - 89 * DAY);
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    assert_eq!(
        r.notes,
        vec!["client certificates: 1 watched, the first expires 2027-03-15 (89 days)"]
    );
}

#[test]
fn a_certificate_inside_two_weeks_is_a_finding_before_it_breaks_anything() {
    let r = judge(&kubeconfig(&[("brad", PLAIN_PEM)]), EXPIRES - 13 * DAY);
    assert_eq!(
        r.failures,
        vec![
            "client certificate brad (CN=brad) expires in 13 day(s), on 2027-03-15: renew with `substrate client-cert brad`"
        ]
    );
    assert!(r.notes.is_empty());
}

#[test]
fn exactly_fourteen_days_left_still_holds() {
    let r = judge(&kubeconfig(&[("brad", PLAIN_PEM)]), EXPIRES - 14 * DAY);
    assert!(r.failures.is_empty(), "{:?}", r.failures);
}

#[test]
fn an_EXPIRED_certificate_says_so() {
    let r = judge(&kubeconfig(&[("brad", PLAIN_PEM)]), EXPIRES + DAY);
    assert_eq!(
        r.failures,
        vec![
            "client certificate brad (CN=brad) EXPIRED on 2027-03-15: renew with `substrate client-cert brad`"
        ]
    );
}

#[test]
fn an_expired_JIT_grant_is_the_grant_working_not_a_finding() {
    let r = judge(
        &kubeconfig(&[("brad", PLAIN_PEM), ("brad-jit", JIT_PEM)]),
        EXPIRES + DAY - 100 * DAY,
    );
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    let r = judge(&kubeconfig(&[("brad-jit", JIT_PEM)]), EXPIRES + DAY);
    assert_eq!(
        r.failures,
        vec!["client certificates: none found in this kubeconfig, so none is watched"],
        "a kubeconfig holding only a JIT grant watches nothing, which must not pass silently"
    );
}

#[test]
fn an_unreadable_certificate_is_a_finding_not_a_skip() {
    let kc = json!({"users": [
        {"name": "broken", "user": {"client-certificate-data": "bm90IGEgY2VydA=="}},
        {"name": "token-user", "user": {"token": "x"}}
    ]});
    let r = judge(&kc, EXPIRES - 50 * DAY);
    assert_eq!(
        r.failures,
        vec![
            "client certificate in kubeconfig user broken could not be read, so its expiry is unknown"
        ]
    );
}

#[test]
fn the_soonest_of_several_is_the_one_reported() {
    let r = judge(
        &kubeconfig(&[("brad", PLAIN_PEM), ("hypervisor-update", PLAIN_PEM)]),
        EXPIRES - 30 * DAY,
    );
    assert_eq!(
        r.notes,
        vec!["client certificates: 2 watched, the first expires 2027-03-15 (30 days)"]
    );
}
