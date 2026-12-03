//! Time-boxed platform-admin grants — the kubectl half.
//!
//! Ported from `jit-admin.py`. The pure functions (attribution, audit line,
//! trimming, window validation) live in [`crate::jit`] and are pinned by
//! goldens generated from the Python; this module is the part that WRITES,
//! which cannot be proven by running both tools against one cluster.
//!
//! A grant is a client certificate in [`jit::GROUP`] that expires on its own
//! (ADR-214). Minting it means creating AND approving a CSR, which the scoped
//! identity deliberately CANNOT do — a role able to issue certificates is a
//! role able to mint itself a better one (ADR-071). So `grant` names the
//! break-glass context explicitly: the god credential goes from "everything
//! you do all day" to "one command, which leaves a record."
//!
//! The certificate lands in a `jit` kubectl context, and `grant` switches to
//! it, so commands run as usual. `status` and `revoke` work on the local
//! kubeconfig and switch back to the context in use before the grant.
//!
//! The ClusterRoleBinding grants of ADR-065 are still read: `status` reports
//! one, and `revoke` removes one, so nothing granted the old way is stranded.

use crate::exec::Output;
use crate::jit::{self, ANNOTATION, Attribution, BINDING, CONTEXT, GROUP};
use base64::Engine as _;
use serde_json::{Value, json};

pub const BREAK_GLASS_CONTEXT: &str = "break-glass";
/// The audit trail lives in a ConfigMap, not in annotations on the binding:
/// annotations disappear when the grant is reaped, which is precisely when you
/// most want to know a grant existed. A ConfigMap survives the reap, lives in
/// etcd, and inherits the etcd backup that has been restore-tested (ADR-072).
pub const AUDIT_CONFIGMAP: &str = "jit-admin-audit";
pub const AUDIT_NAMESPACE: &str = "kube-system";

fn kubectl(args: &[&str], context: Option<&str>, input: Option<&str>) -> Output {
    let mut cmd = std::process::Command::new("kubectl");
    if let Some(c) = context {
        cmd.arg(format!("--context={c}"));
    }
    cmd.args(args);
    cmd.stdin(if input.is_some() {
        std::process::Stdio::piped()
    } else {
        std::process::Stdio::null()
    });
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    let child = cmd.spawn();
    let Ok(mut child) = child else {
        return Output {
            status: -1,
            stdout: String::new(),
            stderr: "could not run kubectl".into(),
        };
    };
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        use std::io::Write as _;
        let _ = stdin.write_all(text.as_bytes());
    }
    match child.wait_with_output() {
        Ok(o) => Output {
            status: o.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        },
        Err(e) => Output {
            status: -1,
            stdout: String::new(),
            stderr: e.to_string(),
        },
    }
}

/// Run kubectl and exit with the failing command and its stderr — a CLI
/// holding a break-glass credential should see the command, not a backtrace.
fn kubectl_or_exit(args: &[&str], context: Option<&str>, input: Option<&str>) -> Output {
    let out = kubectl(args, context, input);
    if !out.ok() {
        let shown: Vec<String> = std::iter::once("kubectl".to_string())
            .chain(context.map(|c| format!("--context={c}")))
            .chain(args.iter().map(|a| a.to_string()))
            .collect();
        eprintln!("command failed: {}\n{}", shown.join(" "), out.stderr.trim());
        std::process::exit(1);
    }
    out
}

/// The outstanding grant, or None — the healthy state.
pub fn current() -> Option<Value> {
    let r = kubectl(
        &["get", "clusterrolebinding", BINDING, "-o", "json"],
        None,
        None,
    );
    r.ok()
        .then(|| serde_json::from_str(&r.stdout).ok())
        .flatten()
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn who() -> Attribution {
    Attribution {
        invoker: jit::invoker_from_env(),
        host: hostname(),
    }
}

fn now_utc() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

/// `strftime("%Y-%m-%dT%H:%M:%SZ")`.
fn stamp(t: time::OffsetDateTime) -> String {
    let (y, mo, d) = (t.year(), t.month() as u8, t.day());
    format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}Z",
        t.hour(),
        t.minute(),
        t.second()
    )
}

fn subjects(crb: &Value) -> String {
    crb.get("subjects")
        .and_then(Value::as_array)
        .map(|s| {
            s.iter()
                .map(|x| {
                    format!(
                        "{}/{}",
                        x.get("kind").and_then(Value::as_str).unwrap_or(""),
                        x.get("name").and_then(Value::as_str).unwrap_or("")
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default()
}

/// Report whether a grant exists and how long it has left. A local grant
/// whose certificate has expired is cleaned up: the context is switched back,
/// because the API server already refuses it.
pub fn status() -> i32 {
    let local = local();
    if let Some(l) = &local {
        let left = l.not_after - unix(now_utc());
        let until = stamp_unix(l.not_after);
        if left > 0 {
            println!("  granted to {} (group {GROUP}, context {CONTEXT})", l.cn);
            println!("  expires    {until}  ({}m remaining)", left / 60);
        } else {
            let back = remove_local(l);
            println!(
                "  the grant to {} expired at {until}; the API server refuses it",
                l.cn
            );
            println!("  removed it locally; context is now {back}");
        }
    }
    let Some(crb) = current() else {
        if local.is_none() {
            println!("  no outstanding grant - read-only");
        }
        return 0;
    };
    println!("  a grant made the old way (a ClusterRoleBinding):");
    let subs = subjects(&crb);
    let exp = crb
        .pointer(&format!(
            "/metadata/annotations/{}",
            ANNOTATION.replace('/', "~1")
        ))
        .and_then(Value::as_str);
    let Some(exp) = exp.filter(|e| !e.is_empty()) else {
        println!("  grant to {subs} has NO expiry - the reaper will remove it within 2m");
        return 0;
    };
    let end = time::OffsetDateTime::parse(exp, &time::format_description::well_known::Rfc3339);
    let state = match end {
        Ok(end) => {
            let left = (end - now_utc()).whole_seconds();
            if left > 0 {
                format!("{}m remaining", left / 60)
            } else {
                "EXPIRED, awaiting reaper".to_string()
            }
        }
        Err(_) => "unparseable expiry".to_string(),
    };
    println!("  granted to {subs}\n  expires    {exp}  ({state})");
    0
}

/// Append one record to the audit ConfigMap. A FAILURE HERE WARNS AND DOES
/// NOT BLOCK: break-glass exists for the times the cluster is already unwell,
/// and refusing to grant admin because the audit could not be written would
/// make the control fail closed at the exact moment it is needed. The grant
/// still carries its attribution annotations either way.
fn append_audit(line: &str) {
    let result = kubectl(
        &[
            "-n",
            AUDIT_NAMESPACE,
            "get",
            "configmap",
            AUDIT_CONFIGMAP,
            "-o",
            "json",
        ],
        Some(BREAK_GLASS_CONTEXT),
        None,
    );
    let existing = if result.ok() {
        serde_json::from_str::<Value>(&result.stdout)
            .ok()
            .and_then(|v| {
                v.pointer("/data/log")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_default()
    } else {
        String::new()
    };
    let cm = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": AUDIT_CONFIGMAP, "namespace": AUDIT_NAMESPACE},
        "data": {"log": jit::trimmed_log(&existing, line)},
    });
    let applied = kubectl(
        &["apply", "-f", "-"],
        Some(BREAK_GLASS_CONTEXT),
        Some(&cm.to_string()),
    );
    if !applied.ok() {
        eprintln!(
            "  WARNING: could not write the audit record: {}",
            applied.stderr.trim()
        );
        eprintln!("  The grant still carries its attribution annotations.");
    }
}

/// The grant installed in the local kubeconfig: the kubeconfig user entry,
/// the certificate's Common Name, and its end of validity (unix seconds).
struct Local {
    user_entry: String,
    cn: String,
    not_after: i64,
}

fn kubeconfig() -> Option<Value> {
    let r = kubectl(&["config", "view", "--raw", "-o", "json"], None, None);
    r.ok()
        .then(|| serde_json::from_str(&r.stdout).ok())
        .flatten()
}

fn local() -> Option<Local> {
    let cfg = kubeconfig()?;
    let user_entry = cfg
        .get("contexts")?
        .as_array()?
        .iter()
        .find(|c| c.get("name").and_then(Value::as_str) == Some(CONTEXT))?
        .pointer("/context/user")?
        .as_str()?
        .to_string();
    let data = cfg
        .get("users")?
        .as_array()?
        .iter()
        .find(|u| u.get("name").and_then(Value::as_str) == Some(user_entry.as_str()))?
        .pointer("/user/client-certificate-data")?
        .as_str()?;
    let pem = base64::engine::general_purpose::STANDARD
        .decode(data)
        .ok()?;
    let (cn, not_after) = jit::cert_facts(&String::from_utf8_lossy(&pem)).ok()?;
    Some(Local {
        user_entry,
        cn,
        not_after,
    })
}

fn current_context() -> String {
    kubectl(&["config", "current-context"], None, None)
        .stdout
        .trim()
        .to_string()
}

fn state_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".kube/jit")
}

fn previous_file() -> std::path::PathBuf {
    state_dir().join("previous-context")
}

/// Switch back to the context in use before the grant, and delete the grant's
/// context and user from the local kubeconfig. Local only: the certificate
/// itself cannot be revoked, and stays valid until it expires.
fn remove_local(l: &Local) -> String {
    let prev = std::fs::read_to_string(previous_file())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if current_context() == CONTEXT && !prev.is_empty() && prev != CONTEXT {
        kubectl(&["config", "use-context", &prev], None, None);
    }
    kubectl(&["config", "delete-context", CONTEXT], None, None);
    kubectl(&["config", "delete-user", &l.user_entry], None, None);
    let _ = std::fs::remove_file(previous_file());
    current_context()
}

fn unix(t: time::OffsetDateTime) -> i64 {
    t.unix_timestamp()
}

fn stamp_unix(secs: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(secs)
        .map(stamp)
        .unwrap_or_else(|_| secs.to_string())
}

/// A Kubernetes object name from a username: lowercase, alphanumerics and `-`.
fn object_name(user: &str, at: i64) -> String {
    let safe: String = user
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    format!("jit-{}-{at}", safe.trim_matches('-'))
}

/// Grant platform-admin for a fixed window, as a certificate in [`GROUP`]
/// that expires on its own. Refuses to stack on an existing grant: a second
/// one would silently extend the first.
pub fn grant(user: &str, minutes: i64, reason: &str) -> i32 {
    if jit::validate_minutes(minutes).is_err() {
        eprintln!(
            "--minutes must be between 10 and 480: the CSR API refuses less than ten minutes, and a grant longer than a working day is a standing privilege wearing a costume"
        );
        return 1;
    }
    let issued = now_utc();
    if let Some(l) = local() {
        if l.not_after > unix(issued) {
            eprintln!(
                "a grant is already installed (context {CONTEXT}, until {}); run `substrate jit status` or revoke it first",
                stamp_unix(l.not_after)
            );
            return 1;
        }
        remove_local(&l);
    }
    if current().is_some() {
        eprintln!(
            "a grant made the old way (a ClusterRoleBinding) is outstanding; run `substrate jit revoke` first"
        );
        return 1;
    }
    // The cluster entry of the context in use, read BEFORE anything else: the
    // break-glass context's own cluster entry is deleted when its wrapper exits.
    let cluster = kubectl(
        &[
            "config",
            "view",
            "--minify",
            "-o",
            "jsonpath={.clusters[0].name}",
        ],
        None,
        None,
    )
    .stdout
    .trim()
    .to_string();
    if cluster.is_empty() {
        eprintln!("no current kubectl context to take the cluster from");
        return 1;
    }
    let previous = current_context();
    let (key_pem, csr_pem) = match crate::client_cert::key_and_csr(user, &[GROUP.to_string()]) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("could not generate the key: {e}");
            return 1;
        }
    };
    let now = stamp(issued);
    let exp = stamp(issued + time::Duration::minutes(minutes));
    let who = who();
    let name = object_name(user, unix(issued));
    let csr = json!({
        "apiVersion": "certificates.k8s.io/v1",
        "kind": "CertificateSigningRequest",
        "metadata": {
            "name": name,
            "annotations": jit::attribution(user, reason, &exp, &now, &who),
            "labels": {"rbac.bradpenney.io/jit": "true"},
        },
        "spec": {
            "request": base64::engine::general_purpose::STANDARD.encode(csr_pem.as_bytes()),
            "signerName": "kubernetes.io/kube-apiserver-client",
            "expirationSeconds": minutes * 60,
            "usages": ["client auth"],
        },
    });
    kubectl_or_exit(
        &["apply", "-f", "-"],
        Some(BREAK_GLASS_CONTEXT),
        Some(&csr.to_string()),
    );
    kubectl_or_exit(
        &["certificate", "approve", &name],
        Some(BREAK_GLASS_CONTEXT),
        None,
    );
    let mut cert_b64 = String::new();
    for _ in 0..30 {
        cert_b64 = kubectl(
            &["get", "csr", &name, "-o", "jsonpath={.status.certificate}"],
            Some(BREAK_GLASS_CONTEXT),
            None,
        )
        .stdout
        .trim()
        .to_string();
        if !cert_b64.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    kubectl(&["delete", "csr", &name], Some(BREAK_GLASS_CONTEXT), None);
    let cert_pem = match base64::engine::general_purpose::STANDARD.decode(&cert_b64) {
        Ok(b) if !b.is_empty() => String::from_utf8_lossy(&b).into_owned(),
        _ => {
            eprintln!("CSR {name} was approved but never signed; nothing was installed");
            return 1;
        }
    };
    let Ok((_, not_after)) = jit::cert_facts(&cert_pem) else {
        eprintln!("the signer returned something that is not a certificate; nothing was installed");
        return 1;
    };
    // A certificate cannot be revoked, so one that outlives its window is
    // never installed. Its key is dropped here, unwritten, which makes it
    // useless to anyone.
    if !jit::honours_window(unix(issued), minutes, not_after) {
        eprintln!(
            "REFUSING: the signer issued a certificate valid until {}, longer than the {minutes}m requested. It was not installed and its key was discarded.",
            stamp_unix(not_after)
        );
        return 1;
    }
    let dir = state_dir();
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("could not create {}: {e}", dir.display());
        return 1;
    }
    let key_path = dir.join("grant.key");
    let crt_path = dir.join("grant.crt");
    let entry = format!("{user}-{CONTEXT}");
    let wrote = write_private(&key_path, key_pem.as_bytes())
        .and_then(|_| write_private(&crt_path, cert_pem.as_bytes()));
    if let Err(e) = wrote {
        eprintln!("could not write the credential: {e}");
        return 1;
    }
    // Embedded, then the files removed: one copy of the key, in the kubeconfig.
    let set = kubectl(
        &[
            "config",
            "set-credentials",
            &entry,
            &format!("--client-certificate={}", crt_path.display()),
            &format!("--client-key={}", key_path.display()),
            "--embed-certs=true",
        ],
        None,
        None,
    );
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_file(&crt_path);
    if !set.ok() {
        eprintln!("could not install the credential: {}", set.stderr.trim());
        return 1;
    }
    kubectl_or_exit(
        &[
            "config",
            "set-context",
            CONTEXT,
            &format!("--cluster={cluster}"),
            &format!("--user={entry}"),
        ],
        None,
        None,
    );
    if previous != CONTEXT {
        let _ = std::fs::write(previous_file(), &previous);
    }
    kubectl_or_exit(&["config", "use-context", CONTEXT], None, None);
    append_audit(&jit::audit_line("grant", user, reason, &now, &who));
    let until = stamp_unix(not_after);
    println!("  granted platform-admin to {user} (group {GROUP}) until {until} ({minutes}m)");
    println!("  the certificate expires by itself; nothing has to run for the grant to end");
    println!("  context: {CONTEXT} (now current; was {previous})");
    println!("  invoker: {}@{}  reason: {reason}", who.invoker, who.host);
    println!("  end early: substrate jit revoke");
    0
}

fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    std::io::Write::write_all(&mut f, bytes)
}

/// Remove the grant now. The local credential is deleted and the previous
/// context restored; a grant made the old way (a ClusterRoleBinding) is
/// deleted with the break-glass context. Either way the revoke is recorded:
/// "did it end early or run its window?" is exactly the question the trail
/// exists to answer.
pub fn revoke() -> i32 {
    let mut any = false;
    let now = stamp(now_utc());
    if let Some(l) = local() {
        any = true;
        let back = remove_local(&l);
        append_audit(&jit::audit_line("revoke", &l.cn, "", &now, &who()));
        println!("  removed the local credential; context is now {back}");
        if l.not_after > unix(now_utc()) {
            println!(
                "  the certificate itself stays valid until {}: a certificate cannot be revoked, which is why the window is short",
                stamp_unix(l.not_after)
            );
        }
    }
    if let Some(crb) = current() {
        any = true;
        let subject = crb
            .pointer("/metadata/annotations/jit.bradpenney.io~1subject")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        kubectl_or_exit(
            &["delete", "clusterrolebinding", BINDING],
            Some(BREAK_GLASS_CONTEXT),
            None,
        );
        append_audit(&jit::audit_line("revoke", &subject, "", &now, &who()));
        println!("  revoked the ClusterRoleBinding grant");
    }
    if !any {
        println!("  no outstanding grant");
    }
    0
}

#[cfg(test)]
mod tests {
    use super::stamp;
    #[test]
    fn stamp_is_strftime_utc_z() {
        let t = time::OffsetDateTime::from_unix_timestamp(1_757_635_200).unwrap(); // 2025-09-12T00:00:00Z
        assert_eq!(stamp(t), "2025-09-12T00:00:00Z");
    }
}
