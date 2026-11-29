//! The gate's DNS probe must be admitted under the API server's `restricted`
//! default (ADR-212): on a fresh cluster it can run before Flux labels
//! `default`. These assert the spec, field by field, against what
//! `restricted` requires, and that it survives the shell quoting it travels in.

use serde_json::Value;
use substrate_core::gate::dns_probe_overrides;

fn spec() -> Value {
    serde_json::from_str(&dns_probe_overrides("gate-dns-1")).expect("overrides must be valid JSON")
}

#[test]
fn the_probe_pod_meets_restricted() {
    let s = spec();
    let pod = &s["spec"]["securityContext"];
    assert_eq!(pod["runAsNonRoot"], true);
    assert_ne!(pod["runAsUser"], 0);
    assert_eq!(pod["seccompProfile"]["type"], "RuntimeDefault");
    let containers = s["spec"]["containers"].as_array().unwrap();
    assert_eq!(containers.len(), 1);
    let c = &containers[0];
    assert_eq!(c["securityContext"]["allowPrivilegeEscalation"], false);
    assert_eq!(c["securityContext"]["capabilities"]["drop"][0], "ALL");
    assert!(c["securityContext"]["capabilities"].get("add").is_none());
    assert!(s["spec"].get("hostNetwork").is_none());
}

#[test]
fn the_probe_still_asks_the_question_it_exists_for() {
    let s = spec();
    let c = &s["spec"]["containers"][0];
    assert_eq!(
        c["name"], "gate-dns-1",
        "kubectl run names the container after the pod"
    );
    assert_eq!(c["args"][0], "nslookup");
    assert_eq!(c["args"][1], "kubernetes.default.svc.cluster.local");
    assert!(c["resources"]["limits"]["memory"].is_string());
}

#[test]
fn the_overrides_hold_no_single_quote_so_the_shell_quoting_holds() {
    assert!(!dns_probe_overrides("gate-dns-1").contains('\''));
}
