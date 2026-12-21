//! Assert the cluster's security invariants still hold, and shout if they do not.
//!
//! WHY THIS EXISTS
//! Every control built through ADR-058..072 is PREVENTIVE. Not one of them
//! notices when it stops being true. Pod Security labels were silently stripped
//! for hours while both Flux Kustomizations reported Ready (ADR-063); the
//! privilege-expiry reaper failed open on a missing base image while
//! `kubectl get cronjob` looked healthy (ADR-065). In both cases the fix was
//! easy and the DISCOVERY was luck.
//!
//! This is the detective half. It re-asserts, from outside, the things the
//! preventive controls are supposed to guarantee.
//!
//! DESIGNED TO RUN READ-ONLY. Every check is a read, so this runs as the scoped
//! `brad` identity and never needs the break-glass certificate (ADR-071). A
//! monitor that requires cluster-admin is a monitor that will be run as root
//! forever.
//!
//! ── ON THE SHAPE OF THIS PORT ────────────────────────────────────────────────
//! Wave 1 of ADR-088, and the pilot precisely because it is read-only.
//!
//! **The checks take parsed JSON, not a cluster.** Every function here is pure:
//! it receives `serde_json::Value` and returns findings. That is what makes them
//! testable against fixtures without a live cluster, and it is the difference
//! between a port that can be PROVEN equivalent and one that can only be run and
//! hoped over.
//!
//! **It still shells out to `kubectl`, deliberately.** `kube-rs` is the eventual
//! destination and is already sanctioned (rustls, no C), but for the pilot the
//! contract that matters is *identical output to the Python*. Shelling out means
//! identical queries and identical credential resolution, so a differential test
//! compares the CHECKS rather than two different client libraries' ideas of what
//! a kubeconfig means. Swapping the transport is a later, separately provable
//! step.
//!
//! **The port REPRODUCES; it does not improve.** Several things below could be
//! written more idiomatically, the string formats especially. They are held
//! byte-identical to the Python on purpose: the differential harness compares
//! output text, and a "nicer" message is an unprovable port.

use serde_json::Value;

/// Namespaces exempt from the default-deny requirement, with the reason.
///
/// flux-system is created by the Flux Operator, not by the config repo, and
/// ships Flux's own `allow-egress`, which allows all egress. Flux pulls from a
/// registry by name, and the cluster's network policy matches addresses only,
/// so its egress cannot be pinned (ADR-213).
pub const NETPOL_EXEMPT: &[(&str, &str)] = &[(
    "flux-system",
    "Flux's own policy allows all egress; a registry reached by name cannot be pinned by address",
)];

/// Subjects legitimately holding cluster-admin. Anything else is an alert.
pub const EXPECTED_CLUSTER_ADMIN: &[&str] = &[
    "Group/system:masters", // the bootstrap certificate itself
    "ServiceAccount/kustomize-controller",
    "ServiceAccount/helm-controller", // binding remains; the SA is gone
    "ServiceAccount/flux-operator",
    "ServiceAccount/longhorn-support-bundle",
];

pub const EXPECTED_POLICIES: &[&str] = &[
    "require-pss-labels",
    "workload-hygiene",
    "pss-loosening-is-platform-only", // ADR-212
    "client-cert-lifetime",           // ADR-214
];

/// What a check produced. Mirrors the Python's two module-level lists.
///
/// Kept as an accumulator passed to each check rather than globals, because a
/// global is what made the Python's `main()` need `global KUBECTL` and a
/// pylint disable. Same behaviour, no shared mutable state.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Invariants that hold. Each one is counted.
    pub notes: Vec<String>,
    /// Invariants that do not. Each one is a finding.
    pub failures: Vec<String>,
    /// Things worth saying that are NOT invariants, such as "peer: none configured"
    /// on a one-host site. Printed, never counted, never published: a line
    /// that cannot fail must not be allowed to raise the number that holds
    /// (ADR-199).
    pub info: Vec<String>,
}

impl Report {
    pub fn note(&mut self, s: impl Into<String>) {
        self.notes.push(s.into());
    }
    pub fn fail(&mut self, s: impl Into<String>) {
        self.failures.push(s.into());
    }
    pub fn info(&mut self, s: impl Into<String>) {
        self.info.push(s.into());
    }
}

/// `items` of a list response, or an empty slice.
///
/// A missing or non-array `items` yields nothing rather than panicking: a check
/// that crashes must not hide the others, which is why the Python wraps every
/// call in try/except.
fn items(d: &Value) -> &[Value] {
    d.get("items").and_then(Value::as_array).map_or(&[], |v| v)
}

fn name_of(o: &Value) -> &str {
    o.pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// Namespaces allowed to enforce LESS than `restricted`, with the level each
/// may go down to and the reason (ADR-062, ADR-212). Anything else below
/// `restricted` is a finding, and so is one of these set lower than listed.
///
/// The same pattern as `EXPECTED_CLUSTER_ADMIN`: the admission policy decides
/// WHO may loosen a namespace; this list asserts nightly WHAT was loosened.
pub const EXPECTED_BELOW_RESTRICTED: &[(&str, &str, &str)] = &[
    (
        "kube-system",
        "privileged",
        "kube-proxy and kube-router share the node's network",
    ),
    (
        "longhorn-system",
        "privileged",
        "block devices, mounts and iSCSI",
    ),
    (
        "metallb-system",
        "privileged",
        "speakers answer ARP on the host network",
    ),
    (
        "etcd-backup",
        "privileged",
        "reads the node's PKI and reaches etcd on loopback",
    ),
    (
        "observability-agents",
        "privileged",
        "node_exporter and Vector read host paths",
    ),
    (
        "k0s-autopilot",
        "privileged",
        "owned by k0s; updates node binaries",
    ),
    ("cert-manager", "baseline", "vendored upstream manifests"),
    (
        "external-secrets",
        "baseline",
        "vendored upstream manifests",
    ),
    ("bindy-system", "baseline", "vendored upstream manifests"),
    (
        "flux-system",
        "baseline",
        "set by flux-operator, the namespace's owner",
    ),
    ("default", "baseline", "the gate's DNS probe runs here"),
    (
        "kube-public",
        "baseline",
        "created by the API server; no pods",
    ),
    (
        "kube-node-lease",
        "baseline",
        "created by the API server; no pods",
    ),
];

/// privileged < baseline < restricted. An unknown value ranks as privileged:
/// the admission policy refuses one, and the check treats it as the loosest.
fn pss_rank(level: &str) -> u8 {
    match level {
        "restricted" => 2,
        "baseline" => 1,
        _ => 0,
    }
}

/// Every namespace declares a Pod Security level, and any level below
/// `restricted` is one the platform decided on.
///
/// A namespace with NO label is the failure ADR-062 started from. Since
/// ADR-212 a namespace below `restricted` must also be on
/// `EXPECTED_BELOW_RESTRICTED`, at no lower a level than listed: privileged
/// is legitimate for kube-system, and only for the namespaces that earned it.
pub fn check_pod_security(namespaces: &Value, r: &mut Report) {
    check_pod_security_against(namespaces, EXPECTED_BELOW_RESTRICTED, r);
}

/// `check_pod_security` with the expected list passed in, so fixtures can
/// exercise it without depending on this cluster's namespaces.
pub fn check_pod_security_against(
    namespaces: &Value,
    expected: &[(&str, &str, &str)],
    r: &mut Report,
) {
    fn level_of(n: &Value) -> Option<&str> {
        n.pointer("/metadata/labels/pod-security.kubernetes.io~1enforce")
            .and_then(Value::as_str)
    }
    let all = items(namespaces);
    let mut missing: Vec<&str> = all
        .iter()
        .filter(|n| level_of(n).is_none())
        .map(name_of)
        .collect();
    if !missing.is_empty() {
        missing.sort_unstable();
        r.fail(format!(
            "namespaces with NO Pod Security enforcement: {}",
            missing.join(", ")
        ));
        return;
    }
    let mut below = 0;
    let mut unexpected: Vec<String> = Vec::new();
    for n in all {
        let (name, level) = (name_of(n), level_of(n).unwrap_or(""));
        if pss_rank(level) == 2 {
            continue;
        }
        below += 1;
        match expected.iter().find(|(ns, _, _)| *ns == name) {
            None => unexpected.push(format!("{name} ({level}, not on the expected list)")),
            Some((_, floor, _)) if pss_rank(level) < pss_rank(floor) => {
                unexpected.push(format!("{name} ({level}, expected no lower than {floor})"));
            }
            Some(_) => {}
        }
    }
    if unexpected.is_empty() {
        r.note(format!(
            "pod security: {}/{} namespaces enforced, {below} below restricted, all expected",
            all.len(),
            all.len()
        ));
    } else {
        unexpected.sort_unstable();
        r.fail(format!(
            "pod security below restricted without a platform decision: {}",
            unexpected.join(", ")
        ));
    }
}

/// `v1.36` or `v1.36.4+k0s` -> 36. None for anything else, `latest` included.
fn k8s_minor(v: &str) -> Option<u32> {
    v.strip_prefix("v1.")?
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

/// The Pod Security version is pinned once, in the API server's default, and
/// no namespace overrides it (ADR-212).
///
/// A namespace carrying its own `enforce-version` is a finding: it is judged
/// by a different standard from every other namespace, which is exactly what
/// the single pin exists to prevent. Then a NOTE comparing the pin with the
/// newest kubelet: a pin behind the nodes is a decision, not a failure, and
/// warn/audit at `latest` are already reporting what the newer standard would
/// refuse. The note is the reminder that the decision is still open.
pub fn check_pod_security_version(namespaces: &Value, nodes: &Value, pin: &str, r: &mut Report) {
    let mut overriding: Vec<String> = items(namespaces)
        .iter()
        .filter_map(|n| {
            n.pointer("/metadata/labels/pod-security.kubernetes.io~1enforce-version")
                .and_then(Value::as_str)
                .map(|v| format!("{} ({v})", name_of(n)))
        })
        .collect();
    if !overriding.is_empty() {
        overriding.sort_unstable();
        r.fail(format!(
            "namespaces overriding the Pod Security pin {pin}: {}",
            overriding.join(", ")
        ));
        return;
    }
    let newest = items(nodes)
        .iter()
        .filter_map(|n| {
            n.pointer("/status/nodeInfo/kubeletVersion")
                .and_then(Value::as_str)
                .and_then(k8s_minor)
        })
        .max();
    match (k8s_minor(pin), newest) {
        (Some(p), Some(n)) if p < n => r.note(format!(
            "pod security version: pinned to {pin}, nodes run v1.{n}; warn and audit \
             report what v1.{n} would refuse"
        )),
        (Some(_), Some(n)) => r.note(format!(
            "pod security version: pinned to {pin}, nodes run v1.{n}"
        )),
        _ => r.note(format!("pod security version: pinned to {pin}")),
    }
}

/// True when a list field is absent or empty: a policy with no rules for a
/// direction it lists denies that direction.
fn no_rules(p: &Value, field: &str) -> bool {
    p.pointer(field)
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty)
}

/// Every namespace should deny ingress and egress by default.
///
/// A policy only counts when it has an EMPTY podSelector (so it catches every
/// pod), lists both directions, and carries NO rules. An ingress-only policy
/// leaves egress wide open, which is the half that matters for exfiltration.
/// And the shape alone proves nothing: `egress: [{}]` on the same selector and
/// types allows all egress (ADR-213).
pub fn check_default_deny(namespaces: &Value, policies: &Value, r: &mut Report) {
    let mut have: Vec<&str> = items(policies)
        .iter()
        .filter(|p| {
            let empty_selector = p
                .pointer("/spec/podSelector")
                .and_then(Value::as_object)
                .is_some_and(|m| m.is_empty());
            let types: Vec<&str> = p
                .pointer("/spec/policyTypes")
                .and_then(Value::as_array)
                .map_or(vec![], |a| a.iter().filter_map(Value::as_str).collect());
            empty_selector
                && types.contains(&"Ingress")
                && types.contains(&"Egress")
                && no_rules(p, "/spec/ingress")
                && no_rules(p, "/spec/egress")
        })
        .filter_map(|p| p.pointer("/metadata/namespace").and_then(Value::as_str))
        .collect();
    have.sort_unstable();
    have.dedup();

    let mut gaps: Vec<&str> = items(namespaces)
        .iter()
        .map(name_of)
        .filter(|n| !have.contains(n) && !NETPOL_EXEMPT.iter().any(|(ex, _)| ex == n))
        .collect();
    if !gaps.is_empty() {
        gaps.sort_unstable();
        r.fail(format!(
            "namespaces with NO default-deny NetworkPolicy: {}",
            gaps.join(", ")
        ));
    } else {
        r.note(format!(
            "network policy: {} namespaces default-deny",
            have.len()
        ));
    }
}

/// cluster-admin must not grow new holders without someone noticing.
///
/// Compared against a recorded baseline. A subject that DISAPPEARED is a note
/// rather than a failure: it means the baseline is stale, not that the cluster
/// is unsafe.
pub fn check_cluster_admin(bindings: &Value, r: &mut Report) {
    let mut subs: Vec<String> = items(bindings)
        .iter()
        .filter(|b| b.pointer("/roleRef/name").and_then(Value::as_str) == Some("cluster-admin"))
        .flat_map(|b| {
            b.get("subjects")
                .and_then(Value::as_array)
                .map_or(vec![], |a| {
                    a.iter()
                        .map(|s| {
                            format!(
                                "{}/{}",
                                s.get("kind").and_then(Value::as_str).unwrap_or("null"),
                                s.get("name").and_then(Value::as_str).unwrap_or("null")
                            )
                        })
                        .collect()
                })
        })
        .collect();
    subs.sort();
    subs.dedup();

    let mut new: Vec<&String> = subs
        .iter()
        .filter(|s| !EXPECTED_CLUSTER_ADMIN.contains(&s.as_str()))
        .collect();
    if !new.is_empty() {
        new.sort();
        let joined: Vec<&str> = new.iter().map(|s| s.as_str()).collect();
        r.fail(format!(
            "UNEXPECTED cluster-admin subjects: {}",
            joined.join(", ")
        ));
    }
    let mut gone: Vec<&str> = EXPECTED_CLUSTER_ADMIN
        .iter()
        .copied()
        .filter(|e| !subs.iter().any(|s| s == e))
        .collect();
    if !gone.is_empty() {
        gone.sort_unstable();
        r.note(format!(
            "cluster-admin subjects removed since baseline: {}",
            gone.join(", ")
        ));
    }
    if new.is_empty() {
        r.note(format!(
            "cluster-admin: {} subjects, all expected",
            subs.len()
        ));
    }
}

/// The admission policies must still exist AND still be enforcing.
///
/// A binding flipped from Deny to Warn is invisible in `kubectl get` output and
/// silently turns a guardrail into a log line (ADR-068).
pub fn check_admission_policies(policies: &Value, bindings: &Value, r: &mut Report) {
    let have: Vec<&str> = items(policies).iter().map(name_of).collect();
    let mut gone: Vec<&str> = EXPECTED_POLICIES
        .iter()
        .copied()
        .filter(|e| !have.contains(e))
        .collect();
    if !gone.is_empty() {
        gone.sort_unstable();
        r.fail(format!("admission policies MISSING: {}", gone.join(", ")));
    }
    let mut denying: Vec<&str> = items(bindings)
        .iter()
        .filter(|b| {
            b.pointer("/spec/validationActions")
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("Deny")))
        })
        .filter_map(|b| b.pointer("/spec/policyName").and_then(Value::as_str))
        .collect();
    denying.sort_unstable();
    denying.dedup();

    if denying.is_empty() {
        r.fail(
            "no admission policy binding is set to Deny -- \
             every guardrail has become advisory",
        );
    } else if gone.is_empty() {
        r.note(format!(
            "admission: {} policies, {} enforcing Deny",
            have.len(),
            denying.len()
        ));
    }
}

/// Flux states that are NORMAL operation rather than a fault.
///
/// A Kustomization that is merely reconciling was once reported as broken,
/// which turned every deploy into a false alarm, and an alert that fires on
/// normal operation is one people learn to ignore.
const PROGRESSING: &[&str] = &[
    "Progressing",
    "ProgressingWithRetry",
    "DependencyNotReady",
    "ReconciliationSucceeded",
    "Unknown",
];

/// Every Flux Kustomization must be Ready, or legitimately mid-reconcile.
///
/// PROGRESSING states are tolerated deliberately (see the constant above). A
/// missing Ready condition is NOT tolerated: absent is not the same as healthy,
/// and treating it as healthy is how a Kustomization that never started looks
/// fine.
///
/// ONE line, whatever the state. The published count is a count of lines, and
/// this check once added a line per Kustomization that was mid-reconcile: a run
/// during a rollout reported "22 of 22 invariants hold" against the usual 19,
/// on the public site, with nothing added to the platform. Which ones are in
/// flight is detail inside the line, never another line.
pub fn check_flux(kustomizations: &Value, r: &mut Report) {
    let all = items(kustomizations);
    let mut bad: Vec<String> = Vec::new();
    let mut moving: Vec<String> = Vec::new();
    for k in all {
        let name = name_of(k);
        let ready = k
            .pointer("/status/conditions")
            .and_then(Value::as_array)
            .and_then(|cs| {
                cs.iter()
                    .find(|c| c.get("type").and_then(Value::as_str) == Some("Ready"))
            });
        match ready {
            None => bad.push(format!("{name} (no Ready condition)")),
            Some(c) => {
                let status = c.get("status").and_then(Value::as_str).unwrap_or("");
                if status != "True" {
                    let reason = c.get("reason").and_then(Value::as_str).unwrap_or("");
                    if PROGRESSING.contains(&reason) || status == "Unknown" {
                        moving.push(format!("{name} ({reason})"));
                    } else {
                        bad.push(format!("{name} ({reason})"));
                    }
                }
            }
        }
    }
    if !bad.is_empty() {
        r.fail(format!("Flux Kustomizations not Ready: {}", bad.join(", ")));
    } else if moving.is_empty() {
        r.note(format!("flux: {} kustomizations reconciling", all.len()));
    } else {
        r.note(format!(
            "flux: {} kustomizations reconciling ({} mid-reconcile: {})",
            all.len(),
            moving.len(),
            moving.join(", ")
        ));
    }
}

/// Every ExternalSecret must still be syncing.
///
/// A secret that stopped syncing keeps working until whatever it holds is
/// rotated, so the failure is invisible right up until it is urgent.
pub fn check_credentials(secrets: &Value, r: &mut Report) {
    let all = items(secrets);
    let stale: Vec<String> = all
        .iter()
        .filter(|e| {
            !e.pointer("/status/conditions")
                .and_then(Value::as_array)
                .is_some_and(|cs| {
                    cs.iter().any(|c| {
                        c.get("type").and_then(Value::as_str) == Some("Ready")
                            && c.get("status").and_then(Value::as_str) == Some("True")
                    })
                })
        })
        .map(|e| {
            format!(
                "{}/{}",
                e.pointer("/metadata/namespace")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                name_of(e)
            )
        })
        .collect();
    if !stale.is_empty() {
        r.fail(format!(
            "ExternalSecrets not syncing (the Secret may still look fine): {}",
            stale.join(", ")
        ));
    } else {
        r.note(format!(
            "credentials: {} external secrets syncing",
            all.len()
        ));
    }
}

/// How long past expiry a grant may linger before it counts as a failure.
///
/// The reaper is a CronJob, so there is always some lag between the moment a
/// grant expires and the moment it is removed. Zero tolerance here would fire
/// on that ordinary gap.
const REAPER_GRACE_SECS: i64 = -300;

/// A JIT grant left outstanding means the reaper is not working.
///
/// The whole value of the time-boxed grant is that it expires on its own. A
/// binding with no expiry annotation is standing cluster-admin wearing the name
/// of a temporary one.
///
/// `binding` is None when the ClusterRoleBinding does not exist. That is the
/// healthy, ordinary case, and the reason this check cannot use the shared
/// query helper: kubectl exits non-zero for "not found", and that is a note,
/// not a failure.
pub fn check_no_standing_grant(binding: Option<&Value>, now_unix: i64, r: &mut Report) {
    let Some(b) = binding else {
        r.note("jit grant: none outstanding");
        return;
    };
    let exp = b
        .pointer("/metadata/annotations/jit.bradpenney.io~1expires-at")
        .and_then(Value::as_str);
    let Some(exp) = exp.filter(|s| !s.is_empty()) else {
        r.fail("a jit-platform-admin grant exists with NO expiry annotation");
        return;
    };
    let parsed = time::OffsetDateTime::parse(exp, &time::format_description::well_known::Rfc3339);
    let Ok(end) = parsed else {
        // The Python reaches this state as an unhandled exception caught by
        // main()'s wrapper, so it also reports a failure, with a different
        // message. Both refuse to call an unparseable expiry healthy, which is
        // the property that matters.
        r.fail(format!(
            "a jit-platform-admin grant has an unparseable expiry annotation: {exp}"
        ));
        return;
    };
    let left = end.unix_timestamp() - now_unix;
    if left < REAPER_GRACE_SECS {
        r.fail(format!(
            "jit grant EXPIRED at {exp} and is still present -- the reaper is not running"
        ));
    } else {
        r.note(format!("jit grant: outstanding, expires {exp}"));
    }
}

/// The standing `jit-admins` binding must bind the group and nothing else.
///
/// Since ADR-214 a grant is a certificate in the `jit-admins` group, and this
/// binding gives that group `platform-admin`. It is safe to leave standing only
/// while it names the group alone: a User or ServiceAccount added to it is
/// standing admin, which is the one thing just-in-time access exists to
/// prevent. A binding to any role but `platform-admin` is a grant widened (or
/// broken) without a decision.
///
/// `binding` is None when it does not exist: grants cannot be used, which is a
/// failure of the access path, not of security, so it is a note.
pub fn check_jit_group_binding(binding: Option<&Value>, r: &mut Report) {
    let Some(b) = binding else {
        r.note("jit-admins binding: absent, so no grant can be used");
        return;
    };
    let subjects: Vec<(String, String)> = b
        .get("subjects")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|x| {
                    (
                        x.get("kind")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        x.get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let role = b
        .pointer("/roleRef/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let group_only = subjects == [("Group".to_string(), "jit-admins".to_string())];
    if !group_only {
        let shown: Vec<String> = subjects.iter().map(|(k, n)| format!("{k}/{n}")).collect();
        r.fail(format!(
            "the jit-admins binding names {} -- anything but Group/jit-admins is standing admin",
            if shown.is_empty() {
                "nothing".to_string()
            } else {
                shown.join(", ")
            }
        ));
    } else if role != "platform-admin" {
        r.fail(format!(
            "the jit-admins binding grants {role:?}, not platform-admin"
        ));
    } else {
        r.note("jit-admins binding: the group only, to platform-admin");
    }
}

/// Days of warning before a client certificate expires.
///
/// Renewal takes minutes, but it needs break-glass, an Infisical login and
/// sudo on both hypervisors, so it is a planned task, not a midnight one. Two
/// weeks covers a holiday.
pub const CERT_WARN_DAYS: i64 = 14;

/// The group a just-in-time grant's certificate carries (ADR-214). Those
/// expire within hours by design, and an expired one left in the kubeconfig
/// is the grant working, not a finding.
pub const JIT_GROUP: &str = "jit-admins";

/// One client certificate from a kubeconfig, parsed before any judgement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCert {
    /// The kubeconfig user entry that holds it.
    pub entry: String,
    /// The certificate's CN: who the API server thinks it is.
    pub user: String,
    /// Its O values: the groups it carries.
    pub groups: Vec<String>,
    /// notAfter, as Unix seconds.
    pub not_after: i64,
}

/// Every client certificate embedded in a kubeconfig (`kubectl config view
/// --raw -o json`).
///
/// An entry whose certificate data does not decode is returned as an error
/// string rather than skipped: a certificate this cannot read is one whose
/// expiry nobody is watching.
pub fn client_certs(kubeconfig: &Value) -> (Vec<ClientCert>, Vec<String>) {
    use base64::Engine as _;
    use x509_cert::der::Decode as _;
    let mut certs = Vec::new();
    let mut unreadable = Vec::new();
    for u in items_at(kubeconfig, "users") {
        let entry = u
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let Some(data) = u
            .pointer("/user/client-certificate-data")
            .and_then(Value::as_str)
        else {
            continue;
        };
        let parsed = base64::engine::general_purpose::STANDARD
            .decode(data.trim())
            .ok()
            .and_then(|pem| String::from_utf8(pem).ok())
            .and_then(|pem| pem_body(&pem))
            .and_then(|der| x509_cert::Certificate::from_der(&der).ok());
        let Some(cert) = parsed else {
            unreadable.push(entry);
            continue;
        };
        let tbs = cert.tbs_certificate();
        let mut user = String::new();
        let mut groups = Vec::new();
        for rdn in tbs.subject().iter_rdn() {
            for atv in rdn.iter() {
                let Some(value) = atv_string(atv) else {
                    continue;
                };
                match atv.oid.to_string().as_str() {
                    "2.5.4.3" => user = value,
                    "2.5.4.10" => groups.push(value),
                    _ => {}
                }
            }
        }
        let not_after = i64::try_from(tbs.validity().not_after.to_unix_duration().as_secs())
            .unwrap_or(i64::MAX);
        certs.push(ClientCert {
            entry,
            user,
            groups,
            not_after,
        });
    }
    (certs, unreadable)
}

fn items_at<'a>(d: &'a Value, key: &str) -> &'a [Value] {
    d.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn pem_body(pem: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let body: String = pem
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN CERTIFICATE-----"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .collect();
    base64::engine::general_purpose::STANDARD.decode(body).ok()
}

fn atv_string(atv: &x509_cert::attr::AttributeTypeAndValue) -> Option<String> {
    use x509_cert::der::asn1::{PrintableStringRef, Utf8StringRef};
    atv.value
        .decode_as::<Utf8StringRef<'_>>()
        .map(|s| s.as_str().to_string())
        .or_else(|_| {
            atv.value
                .decode_as::<PrintableStringRef<'_>>()
                .map(|s| s.as_str().to_string())
        })
        .ok()
}

/// No client certificate the platform relies on may be near its end.
///
/// Kubernetes client certificates cannot be revoked, so they are issued for 90
/// days and renewed by hand. Nothing renewed them: on 2026-12-15 the identity
/// this check logs in with had expired overnight, and every other line failed
/// with the API server asking for credentials (bug-269). Expiry is a date
/// known 90 days ahead; this turns it into a finding two weeks early.
///
/// Reads the kubeconfig of the user the check runs as. Certificates are issued
/// from one hypervisor, so that host's kubeconfig holds every identity the
/// platform's hosts use; a peer's holds only its own.
pub fn check_client_certs(
    certs: &[ClientCert],
    unreadable: &[String],
    now_unix: i64,
    r: &mut Report,
) {
    for e in unreadable {
        r.fail(format!(
            "client certificate in kubeconfig user {e} could not be read, so its expiry is unknown"
        ));
    }
    let watched: Vec<&ClientCert> = certs
        .iter()
        .filter(|c| !c.groups.iter().any(|g| g == JIT_GROUP))
        .collect();
    if watched.is_empty() {
        if unreadable.is_empty() {
            r.fail("client certificates: none found in this kubeconfig, so none is watched");
        }
        return;
    }
    let mut ok = true;
    for c in &watched {
        let days = (c.not_after - now_unix).div_euclid(86_400);
        let date = fmt_date(c.not_after);
        if c.not_after <= now_unix {
            ok = false;
            r.fail(format!(
                "client certificate {} (CN={}) EXPIRED on {date}: renew with `substrate client-cert {}`",
                c.entry, c.user, c.user
            ));
        } else if days < CERT_WARN_DAYS {
            ok = false;
            r.fail(format!(
                "client certificate {} (CN={}) expires in {days} day(s), on {date}: renew with `substrate client-cert {}`",
                c.entry, c.user, c.user
            ));
        }
    }
    if ok && unreadable.is_empty() {
        let soonest = watched.iter().map(|c| c.not_after).min().unwrap_or(0);
        r.note(format!(
            "client certificates: {} watched, the first expires {} ({} days)",
            watched.len(),
            fmt_date(soonest),
            (soonest - now_unix).div_euclid(86_400)
        ));
    }
}

fn fmt_date(unix: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(unix)
        .map(|t| format!("{:04}-{:02}-{:02}", t.year(), u8::from(t.month()), t.day()))
        .unwrap_or_else(|_| unix.to_string())
}

/// Host units whose failure means something stopped protecting the cluster.
///
/// Not an inventory of every timer: only the ones whose SILENCE is dangerous.
pub const WATCHED_UNITS: &[&str] = &[
    "hypervisor-update.service",
    "nextcloud-backup.service",
    "ddns-cloudflare.service",
    "homelab-update.service",
    // These three have no OnFailure= of their own, so this is their ONLY
    // coverage. Until 2026-08-28 they had neither, and auto-roll had already
    // failed unnoticed on Aug 26 ("Could not resolve hostname github.com") --
    // the unit that rolls the fleet onto patched images, silently not running.
    "auto-roll.service",
    "gcal-sync.service",
    "nextcloud-cron.service",
    // The upgrade nag. Its failure mode is invisible by construction: if it
    // stops running, the symptom is the ABSENCE of a reminder, so nothing else
    // would ever notice that platform upgrades were piling up unreviewed.
    "component-nag.service",
    // Publishes each run to the public site (ADR-194). Fired by posture-check
    // itself, so its failure would otherwise show only as a strip that never
    // updates -- and "stale" on the site says nothing about why.
    "publish-status.service",
    // NOT posture-check.service itself. Watching yourself deadlocks: one failure
    // marks the unit failed, the next run then fails BECAUSE it is failed, and it
    // can never clear -- the unit only leaves the failed state by succeeding.
    // Caught by running it while it happened to be in that state.
];

/// What systemd reported, gathered before any judgement is made about it.
///
/// Separated from the check for the same reason the kubectl checks take parsed
/// JSON: the decision logic is then a pure function that fixtures can exercise,
/// including the states a healthy host never reaches.
#[derive(Debug, Default)]
pub struct SystemdState {
    /// `systemctl is-system-running`: "running", "degraded", ...
    pub system_status: String,
    /// Watched units that report `failed`, with their ExecMainExitTimestamp.
    pub failed_watched: Vec<(String, String)>,
    /// Every unit systemd currently lists as failed, watched or not.
    pub all_failed: Vec<String>,
}

/// Catch host-side automation that has quietly stopped working.
///
/// WHY THIS EXISTS
/// `hypervisor-update.service` failed five nights running -- the host applied no
/// updates and never rebooted -- and nobody knew, because that unit had no
/// OnFailure= wired. It was found by reading the journal for an unrelated
/// reason.
///
/// Two of the watched units had broken notification paths when this was
/// written: one had no OnFailure at all, another had it in the [Service]
/// section where systemd silently ignores it. Both are fixed, but the lesson is
/// that per-unit alerting is something you can forget to add. This check does
/// not depend on remembering.
pub fn check_failed_units(state: &SystemdState, r: &mut Report) {
    for (unit, when) in &state.failed_watched {
        let when = if when.is_empty() { "unknown" } else { when };
        r.fail(format!("systemd unit {unit} is FAILED (since {when})"));
    }
    // A failed unit is a finding, not a footnote. This previously recorded
    // unwatched failures as a NOTE, so the run could print "all invariants hold"
    // while systemd was sitting in a degraded state -- a contradiction that
    // teaches the reader to distrust the summary line.
    if state.system_status == "degraded" {
        let others: Vec<&str> = state
            .all_failed
            .iter()
            .map(String::as_str)
            .filter(|u| !WATCHED_UNITS.contains(u))
            .take(5)
            .collect();
        if !others.is_empty() {
            r.fail(format!(
                "systemd is degraded; failed units not on the watch list: {}",
                others.join(", ")
            ));
        }
    }
    // Deliberately inspects EVERY failure recorded so far, not just this
    // check's, faithful to the Python, which reads the shared list. In
    // practice only this check emits "systemd unit", but narrowing it would be
    // a behaviour change smuggled in as a tidy-up.
    if !r.failures.iter().any(|f| f.contains("systemd unit")) {
        r.note(format!(
            "host units: {} watched, none failed",
            WATCHED_UNITS.len()
        ));
    }
}

/// One host's answer to the SELinux probe.
///
/// `output` is None when the host was unreachable OR produced nothing. The
/// Python treats both identically, and the distinction does not change what can
/// be concluded: either way the control was not verified there.
#[derive(Debug)]
pub struct SelinuxProbe {
    pub label: String,
    pub output: Option<String>,
}

/// Assert SELinux is ENFORCING on both hypervisors, with no escape hatches.
///
/// Both hosts were found already enforcing on 2026-08-29 with a clean
/// policy (zero permissive domains and zero custom modules), so nothing had to
/// be done. That is why this check exists: nothing was watching it, so a
/// drift to permissive, or a `semanage permissive -a` added to work around one
/// awkward denial, would have gone unnoticed indefinitely.
///
/// Mode alone is not the property. A host can report `enforcing` while
/// individual domains run permissive, which is a per-domain opt-out of the whole
/// control, so the domain count is asserted too.
pub fn check_selinux(probes: &[SelinuxProbe], r: &mut Report) {
    for p in probes {
        let Some(out) = p.output.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            // Information, not a failure and NOT a held invariant. An
            // unreachable host is not evidence the control is broken, but it
            // is also not evidence it holds, and a line that was never
            // asserted must not raise the number that holds (bug-174).
            r.info(format!("selinux: {} unreachable, not checked", p.label));
            continue;
        };
        let fields: Vec<&str> = out.split_whitespace().collect();
        let mode = fields.first().copied().unwrap_or("?");
        // A non-numeric count reads as zero, matching the Python's except
        // ValueError. It is the permissive-DOMAIN count that matters, and an
        // unparseable one should not manufacture a failure.
        let permissive: u32 = fields.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);

        if mode != "Enforcing" {
            r.fail(format!(
                "selinux: {} is {mode}, expected Enforcing",
                p.label
            ));
        } else if permissive > 0 {
            r.fail(format!(
                "selinux: {} is Enforcing but {permissive} domain(s) are \
                 permissive (a per-domain opt-out of the control)",
                p.label
            ));
        } else {
            r.note(format!(
                "selinux: {} enforcing, no permissive domains",
                p.label
            ));
        }
    }
}

/// Said once when a site has no peer hypervisor at all: the peer checks are
/// not skipped invariants, they are invariants that do not exist here.
pub fn note_no_peers(r: &mut Report) {
    r.info("peer: none configured, so peer checks do not apply (one-host site)");
}

/// Peer units this host watches on the OTHER hypervisors' behalf.
pub const PEER_UNITS: &[&str] = &["hypervisor-update.service"];

/// One peer unit's reported state. `state` is None when the host was
/// unreachable, which is distinct from an empty answer, which means the same thing here
/// but should not be confused with the unit being healthy.
#[derive(Debug)]
pub struct PeerUnitState {
    pub label: String,
    pub unit: String,
    pub state: Option<String>,
}

/// Assert the peer hypervisor's maintenance is not silently failing.
///
/// server2's `hypervisor-update` had been aborting nightly since Aug 25 with a
/// stale kubeconfig -- the identical fault as server1, found only because
/// someone went looking. It had no OnFailure of its own, so nothing on that host
/// could report it; as of 2026-08-28 it does (deploy_updates.py now ships
/// hypervisor-update-notify.service to every hypervisor). This check stays as
/// the second layer: it catches a host whose own notifier is broken or whose
/// ntfy topic is unreachable.
pub fn check_peer_units(states: &[PeerUnitState], r: &mut Report) {
    for s in states {
        match s.state.as_deref().map(str::trim).unwrap_or("") {
            "failed" => r.fail(format!("peer {}: {} is FAILED", s.label, s.unit)),
            // Unreachable is worth knowing, but it is not a security finding --
            // do not fail the whole check because a host is briefly rebooting.
            // Nor is it an invariant that held (bug-174).
            "" => r.info(format!(
                "peer {}: unreachable, {} not checked",
                s.label, s.unit
            )),
            other => r.note(format!("peer {}: {} {other}", s.label, s.unit)),
        }
    }
}

/// What the two origin-lock probes returned, gathered before judgement.
///
/// `through` is the status via Cloudflare; `direct` is the status when the
/// proxy is bypassed by resolving the hostname straight to the origin. Both are
/// raw curl `%{http_code}` output. "000" means the connection never completed,
/// which for `direct` is the DESIRED answer.
#[derive(Debug, Default)]
pub struct OriginProbe {
    /// None when no public hostname is configured at all.
    pub hostname_configured: bool,
    /// The address a PUBLIC resolver gave for the hostname, which `through`
    /// was pinned to. None when no public resolver answered; then `through`
    /// was never probed, and the check must say so rather than pass.
    ///
    /// The hypervisor's own resolver cannot be trusted for this: with
    /// split-horizon (ADR-187) it answers the ingress's LAN address, and a
    /// probe that followed it would collect its 200 from one room away and
    /// report that as "through Cloudflare".
    pub edge: Option<String>,
    pub through: String,
    /// None when no origin address is configured, so the bypass was not tried.
    pub direct: Option<String>,
}

/// The public site must answer through Cloudflare and REFUSE a direct hit.
///
/// The hostname and origin address come from site.yml, which is gitignored:
/// `substrate` is a public repository and the WAN address does not belong in it.
///
/// This is the check that would have caught the original exposure, and it is
/// the one most likely to regress: the allowlist is a static list of Cloudflare
/// ranges (ADR-070) and a stale list fails closed.
pub fn check_origin_lock(p: &OriginProbe, r: &mut Report) {
    if !p.hostname_configured {
        // Not configured is not asserted: a site with no public hostname has
        // no origin to lock, and the count must say so by leaving it out.
        r.info("origin lock: no public_hostname configured, not asserted");
        return;
    }
    let Some(edge) = p.edge.as_deref() else {
        // A check that cannot see must fail loudly, not pass quietly.
        r.fail("public site: no public resolver answered for the hostname, so the Cloudflare path was NOT probed");
        return;
    };
    if p.through != "200" {
        r.fail(format!(
            "public site via Cloudflare returned {}, expected 200",
            p.through
        ));
    } else {
        r.note(format!("public site: 200 through Cloudflare (edge {edge})"));
    }
    let Some(direct) = p.direct.as_deref() else {
        r.info("origin lock: no origin_ip configured, bypass not asserted");
        return;
    };
    if direct == "200" {
        // The one finding in this whole file that means someone can reach the
        // ingress without passing the edge allowlist.
        r.fail(
            "ORIGIN LOCK BROKEN: the ingress answers a direct connection that \
             bypasses Cloudflare (ADR-070)",
        );
    } else {
        let shown = if direct.is_empty() {
            "no response"
        } else {
            direct
        };
        r.note(format!("origin lock: direct bypass refused ({shown})"));
    }
}

/// The config artifact's signature must still be verified on every pull.
///
/// `spec.verify` can be removed from the OCIRepository without anything
/// breaking -- Flux keeps reconciling perfectly, just without checking who
/// produced the artifact. The failure is invisible by construction, which is
/// exactly the kind that needs an external assertion.
///
/// The three failures below are ORDERED, and each returns early, because they
/// are progressively weaker states: no verification at all, verification that
/// would accept anyone's signature, and verification that is configured but not
/// currently passing. Reporting all three at once would bury the first.
pub fn check_source_verified(repo: &Value, r: &mut Report) {
    let verify = repo.pointer("/spec/verify");
    let Some(verify) = verify.filter(|v| !v.is_null()) else {
        r.fail(
            "the config artifact is NO LONGER signature-verified \
             (spec.verify removed from the OCIRepository)",
        );
        return;
    };
    // Without an identity match, cosign accepts ANY valid Sigstore signature
    // from anyone who can get a certificate from a public CA. That
    // is weaker than it looks and reads as "verification: on".
    if verify
        .get("matchOIDCIdentity")
        .and_then(Value::as_array)
        .is_none_or(|a| a.is_empty())
    {
        r.fail(
            "cosign verification has no matchOIDCIdentity, so it would \
             accept ANY valid Sigstore signature, including an attacker's",
        );
        return;
    }
    let cond = repo
        .pointer("/status/conditions")
        .and_then(Value::as_array)
        .and_then(|cs| {
            cs.iter()
                .find(|c| c.get("type").and_then(Value::as_str) == Some("SourceVerified"))
        });
    match cond {
        Some(c) if c.get("status").and_then(Value::as_str) == Some("True") => {
            r.note("supply chain: artifact signature verified against the pinned identity")
        }
        other => {
            let msg = other
                .and_then(|c| c.get("message").and_then(Value::as_str))
                .unwrap_or("no SourceVerified condition");
            r.fail(format!("artifact signature NOT verified: {msg}"));
        }
    }
}

/// One port's two-directional probe result.
///
/// `leaked` answers "can the source that MUST NOT reach this port reach it?"
/// `permitted` answers "can the source that MUST reach it reach it?" It is
/// None when it was not probed, which the Python does only after `leaked` comes
/// back false. None is inconclusive in both fields, never a verdict.
#[derive(Debug)]
pub struct FirewallProbe {
    pub port: u16,
    pub what: String,
    pub allowed_label: String,
    pub denied_label: String,
    pub leaked: Option<bool>,
    pub permitted: Option<bool>,
}

/// The firewall must REFUSE what its allow-list claims to restrict.
///
/// WHY THIS EXISTS. deploy-observability.py has always written per-source
/// `accept` rich rules for 9100 and 9428, under a comment reading "ALLOW-LIST,
/// not a LAN range (the standing rule)". On 2026-09-02 a negative test showed
/// all of them reachable from hosts that were never allow-listed. The default
/// zone on this workstation opens 1025-65535/tcp, and an `accept` rule on top of
/// an already-open range restricts nothing at all. The rules had been decorative
/// since the day they were written, and every check in this file passed
/// throughout, because nothing here asked whether a refusal refuses.
///
/// Asserting the rules EXIST would have reproduced the original mistake. So this
/// connects from a source that must be denied and fails if it succeeds, and from
/// one that must be allowed and warns if it does not. Both directions: a
/// firewall that blocks everything is not correct either, it is just broken in
/// the direction nobody notices until a scrape goes missing.
///
/// `probes` is None when the site config lacks what the matrix needs.
pub fn check_firewall_restrictions(probes: Option<&[FirewallProbe]>, r: &mut Report) {
    let Some(probes) = probes else {
        // No peer to probe from, or no local address to probe: nothing was
        // asserted, so nothing is counted.
        r.info("firewall: no peer or local address configured, not asserted");
        return;
    };
    let mut checked = 0usize;
    let mut ports = std::collections::BTreeSet::new();
    for p in probes {
        match p.leaked {
            None => {
                r.info(format!(
                    "firewall: {} not checked ({} unreachable)",
                    p.port, p.denied_label
                ));
                continue;
            }
            Some(true) => {
                r.fail(format!(
                    "firewall: {} ({}) is reachable from {}, which is NOT allow-listed",
                    p.port, p.what, p.denied_label
                ));
                continue;
            }
            Some(false) => {}
        }
        match p.permitted {
            Some(false) => {
                // The other direction, and it matters just as much: a firewall
                // that blocks everything is not correct, it is broken where
                // nobody looks until a scrape quietly stops arriving.
                r.fail(format!(
                    "firewall: {} ({}) is refused for {}, which MUST reach it",
                    p.port, p.what, p.allowed_label
                ));
                continue;
            }
            None => {
                // A refusal on its own proves nothing about an allow-list: a
                // port with nothing listening refuses everyone too. Until the
                // ALLOWED source is seen to connect, this port is information,
                // not an invariant that holds (bug-211).
                r.info(format!(
                    "firewall: {} refused the denied source, but the allowed side ({}) was not reached, so the allow-list is unproven",
                    p.port, p.allowed_label
                ));
                continue;
            }
            Some(true) => {}
        }
        checked += 1;
        ports.insert(p.port);
    }
    if checked > 0 {
        // Distinct PORTS, not probes: with N peers every port is asked N
        // times, and "6 ports" would be a lie the strip repeats. The number
        // of vantage points is said only when there is more than one, so a
        // two-host site's line reads exactly as it always has.
        let vantage = checked / ports.len().max(1);
        let from = if vantage > 1 {
            format!(", asked from {vantage} peers")
        } else {
            String::new()
        };
        r.note(format!(
            "firewall: {} port(s) refuse non-allow-listed sources{from}",
            ports.len()
        ));
    }
}

/// Every declared backup succeeded recently enough to still be an assurance.
///
/// THE GAP THIS CLOSES (ADR-202). Fifteen invariants were re-asserted nightly and
/// not one of them was "the backups ran". The platform's whole claim is that a
/// node is rebuilt rather than repaired, and a rebuild restores from a backup, so
/// the backup was the single load-bearing thing nothing checked. A restore drill
/// passing in September says the mechanism worked once; it says nothing about
/// whether last night produced a file.
///
/// Reads `status.lastSuccessfulTime` on the CronJob, which is the completion of
/// the last job that SUCCEEDED. Deliberately not `lastScheduleTime`: a CronJob
/// that fires every night and fails every night keeps a fresh
/// `lastScheduleTime` forever, which is the silent failure worth
/// catching. It is how both RWO backup CronJobs ran for weeks without ever
/// having worked.
///
/// A declared backup that is ABSENT from the cluster fails rather than being
/// skipped. Deleting a backup must not be a way to stop being asked about it.
pub fn check_backups_fresh(
    cronjobs: &Value,
    declared: &[crate::config::BackupExpectation],
    now_unix: i64,
    r: &mut Report,
) {
    if declared.is_empty() {
        // Uncounted, per ADR-199: a site that declares no backups has not
        // thereby proved anything, so this must never raise the number that
        // holds.
        r.info("backups: none declared, not asserted");
        return;
    }
    for want in declared {
        let found = items(cronjobs).iter().find(|c| {
            name_of(c) == want.cronjob
                && c.pointer("/metadata/namespace").and_then(Value::as_str)
                    == Some(want.namespace.as_str())
        });
        let label = format!("{}/{}", want.namespace, want.cronjob);
        let Some(cj) = found else {
            r.fail(format!(
                "backup {label}: declared but no such CronJob in the cluster"
            ));
            continue;
        };
        let Some(last) = cj
            .pointer("/status/lastSuccessfulTime")
            .and_then(Value::as_str)
        else {
            r.fail(format!(
                "backup {label}: has never recorded a successful run"
            ));
            continue;
        };
        let Some(at) = parse_rfc3339_unix(last) else {
            r.fail(format!(
                "backup {label}: lastSuccessfulTime {last:?} is not a timestamp"
            ));
            continue;
        };
        let age_h = (now_unix - at) as f64 / 3600.0;
        if age_h > want.max_age_hours as f64 {
            r.fail(format!(
                "backup {label}: last success {age_h:.1}h ago, over the {}h limit",
                want.max_age_hours
            ));
        } else {
            r.note(format!(
                "backup {label}: last success {age_h:.1}h ago, within {}h",
                want.max_age_hours
            ));
        }
    }
}

/// Seconds since the epoch for an RFC 3339 instant in UTC, as Kubernetes writes
/// them (`2026-10-02T03:19:00Z`).
///
/// Hand-rolled rather than pulling in a date crate: the only shape that ever
/// reaches it is a Kubernetes timestamp, which is always UTC and always this
/// layout. Anything else returns None and the caller files a failure, so a
/// surprise format is reported rather than silently treated as fresh.
fn parse_rfc3339_unix(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || *b.last()? != b'Z' {
        return None;
    }
    let num = |a: usize, z: usize| s.get(a..z)?.parse::<i64>().ok();
    let (y, mo, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, mi, sec) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    // Days from the epoch by the civil-from-days algorithm, which needs no
    // table and no leap-year special case at the call site.
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = y2 - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + sec)
}

/// Every volume keeps a usable replica on every hypervisor.
///
/// THE CLAIM THIS REPLACES (bug-200). The Longhorn settings said storage
/// "survives losing server1 as long as a replica landed on server2 — which the
/// anti-affinity makes the default behaviour". Nothing checked it, and on
/// 2026-10-23 every replica of every volume was on server1: anti-affinity was
/// per NODE, no node carried the zone label Longhorn reads, and Longhorn placed
/// replicas by free disk. Losing one machine would have lost all of it. The
/// claim was true only in a comment.
///
/// Asserted on OUTCOME, not on configuration: which hypervisor each replica's
/// node sits on, via the label the cluster's own spread constraints use. A
/// correct zone label with replicas still piled on one machine fails here; so
/// would a future setting that looks right and is not.
///
/// A replica counts only if it is a real copy, by the rule the roll's guard
/// uses: never failed, finished building at least once, and on a live disk
/// under the UUID it records. A STOPPED replica of a detached volume counts,
/// because its data is on that disk and that is the whole question. One still
/// rebuilding does not, and neither does a record left behind on a disk a roll
/// destroyed. The first version counted both, and on the night it shipped it
/// reported two volumes as spanning both machines on the strength of replicas
/// that were still being built. One line when every volume holds; one finding per volume that does
/// not, naming the volume and how many machines its replicas reach, never the
/// machines themselves (nothing published names one).
///
/// A one-hypervisor site has no second failure domain to assert, and a site with
/// no volumes has nothing to place: both are information, never counted
/// (ADR-199).
pub fn check_replicas_span_hypervisors(
    volumes: &Value,
    replicas: &Value,
    nodes: &Value,
    lh_nodes: &Value,
    r: &mut Report,
) {
    use std::collections::{BTreeMap, BTreeSet};
    let node_hv: BTreeMap<&str, &str> = items(nodes)
        .iter()
        .filter_map(|n| {
            let hv = n
                .pointer("/metadata/labels")
                .and_then(|l| l.get(crate::render::HYPERVISOR_LABEL))
                .and_then(Value::as_str)?;
            Some((name_of(n), hv))
        })
        .collect();
    let all: BTreeSet<&str> = node_hv.values().copied().collect();
    if all.len() < 2 {
        r.info("storage spread: fewer than two hypervisors, not asserted");
        return;
    }
    let mut vols: Vec<&Value> = items(volumes).iter().collect();
    if vols.is_empty() {
        r.info("storage spread: no volumes, not asserted");
        return;
    }
    vols.sort_by_key(|v| name_of(v));
    // The SAME rule the roll's last-replica guard uses (crate::longhorn), so
    // the nightly line and the guard can never disagree about what a copy is.
    let live = crate::longhorn::live_disks(lh_nodes);

    let (mut held, mut short) = (0, 0);
    for v in vols {
        let vol = name_of(v);
        let label = match (
            v.pointer("/status/kubernetesStatus/namespace")
                .and_then(Value::as_str),
            v.pointer("/status/kubernetesStatus/pvcName")
                .and_then(Value::as_str),
        ) {
            (Some(ns), Some(pvc)) if !ns.is_empty() && !pvc.is_empty() => format!("{ns}/{pvc}"),
            _ => vol.to_string(),
        };
        let reached: BTreeSet<&str> = items(replicas)
            .iter()
            .filter(|rep| rep.pointer("/spec/volumeName").and_then(Value::as_str) == Some(vol))
            .filter(|rep| crate::longhorn::replica_is_live(rep, &live))
            .filter_map(|rep| rep.pointer("/spec/nodeID").and_then(Value::as_str))
            .filter_map(|node| node_hv.get(node).copied())
            .collect();
        if reached.len() == all.len() {
            held += 1;
        } else {
            short += 1;
            r.fail(format!(
                "storage {label}: replicas on {} of {} hypervisors, so losing one machine could lose this volume",
                reached.len(),
                all.len()
            ));
        }
    }
    // The invariant is "EVERY volume", so one short volume withholds the line
    // rather than leaving a note that is true of the others.
    if short == 0 {
        r.note(format!(
            "storage: {held} volume(s), each with a replica on every hypervisor ({})",
            all.len()
        ));
    }
}
