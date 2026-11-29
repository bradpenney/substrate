//! Provisioning the fleet: host preparation, VM lifecycle, cluster join.
//!
//! Ported from `provision.py`. The goal is not a Rust program that builds *a*
//! cluster — it is one that builds the SAME cluster, so behaviour is
//! reproduced as written even where the Python is surprising. Where the Python
//! is wrong, that is recorded rather than silently corrected: a fix smuggled
//! into a port cannot be reviewed as a fix.

use crate::config::SiteConfig;
use crate::exec::{Host, run, run_checked};
use anyhow::{Context, Result, bail};

/// Tools a hypervisor must have before anything is attempted.
pub const REQUIRED_TOOLS: &[&str] = &[
    "virsh",
    "virt-install",
    "virt-xml",
    "mkisofs",
    "curl",
    "sha256sum",
];

fn virsh(args: &[&str]) -> Vec<String> {
    let mut v = vec!["virsh".to_string(), "-c".into(), "qemu:///system".into()];
    v.extend(args.iter().map(|a| a.to_string()));
    v
}

/// Fail fast, with a useful message, if a host is missing tooling.
///
/// Learned the hard way: server1 had `virsh` and `qemu-kvm` (from desktop and
/// Docker use) but never `virt-install`, because it had never been a
/// hypervisor. Without this check that surfaces ~2 minutes into a run as a bare
/// missing-executable error, AFTER the ISO has already been downloaded.
pub fn preflight(host: &Host) -> Result<()> {
    let mut missing = Vec::new();
    for tool in REQUIRED_TOOLS {
        let argv = vec!["sh", "-c", &format!("command -v {tool} >/dev/null")]
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>();
        if !run(host, &argv, None).map(|o| o.ok()).unwrap_or(false) {
            missing.push(*tool);
        }
    }
    if !missing.is_empty() {
        bail!(
            "[{}] missing required tools: {}\n  install with: sudo dnf install -y \
             virt-install libvirt-client genisoimage",
            host.name,
            missing.join(", ")
        );
    }
    Ok(())
}

/// Make sure the VM-disk pool exists and is fit for VM images.
///
/// The pool must already exist — this refuses rather than creating one, because
/// its backing (LVM volume group vs plain directory) is a host-level storage
/// decision that provisioning must not make on someone's behalf.
pub fn ensure_disk_pool(host: &Host) -> Result<()> {
    if !run(host, &virsh(&["pool-info", &host.disk_pool]), None)
        .map(|o| o.ok())
        .unwrap_or(false)
    {
        bail!(
            "[{}] disk pool {:?} does not exist — create it before provisioning",
            host.name,
            host.disk_pool
        );
    }
    if !host.pool_needs_nocow {
        return Ok(());
    }

    // btrfs is copy-on-write; VM images on CoW fragment badly and slow to a
    // crawl. `chattr +C` only affects files created AFTER it is set, so this
    // has to happen before the first disk is provisioned.
    let dump = format!(
        "virsh -c qemu:///system pool-dumpxml {} | sed -n 's:.*<path>\\(.*\\)</path>.*:\\1:p'",
        host.disk_pool
    );
    let path = run(host, &["sh".to_string(), "-c".into(), dump], None)
        .map(|o| o.stdout.trim().to_string())
        .unwrap_or_default();
    if path.is_empty() {
        println!(
            "[{}] WARNING: could not determine pool path; skipping no-CoW setup",
            host.name
        );
        return Ok(());
    }

    // `sudo` is required for BOTH the check and the change: the pool dir is
    // root-owned 0711, so an unprivileged `lsattr` returns "Permission denied"
    // rather than the flags. Without sudo the check silently never matches and
    // chattr is re-run on every single provisioning pass.
    let probe = format!("sudo lsattr -d {path} 2>/dev/null | cut -d' ' -f1");
    let already = run(host, &["sh".to_string(), "-c".into(), probe], None)
        .map(|o| o.stdout)
        .unwrap_or_default();
    if already.contains('C') {
        println!("[{}] {path} already no-CoW", host.name);
        return Ok(());
    }
    println!(
        "[{}] setting no-CoW (chattr +C) on {path} — btrfs pool",
        host.name
    );
    let argv = vec![
        "sudo".to_string(),
        "chattr".into(),
        "+C".into(),
        path.clone(),
    ];
    match run(host, &argv, None) {
        Ok(o) if o.ok() => {}
        // Not fatal — VMs still work, just with CoW fragmentation — but it must
        // be visible rather than swallowed.
        Ok(o) => println!(
            "[{}] WARNING: chattr +C failed on {path}: {}",
            host.name,
            o.stderr.trim()
        ),
        Err(e) => println!("[{}] WARNING: chattr +C failed on {path}: {e}", host.name),
    }
    Ok(())
}

/// Make sure the ISO pool exists and is started.
///
/// Separate from the disk pool because the two differ per host — the disk pool
/// may be LVM or a directory, while ISOs are always a plain directory that qemu
/// must be able to read.
pub fn ensure_iso_pool(host: &Host, cfg: &SiteConfig) -> Result<()> {
    let pool = &cfg.libvirt.iso_pool;
    if run(host, &virsh(&["pool-info", pool]), None)
        .map(|o| o.ok())
        .unwrap_or(false)
    {
        return Ok(());
    }
    println!("[{}] defining ISO pool {pool:?}...", host.name);
    run_checked(
        host,
        &virsh(&[
            "pool-define-as",
            pool,
            "dir",
            "--target",
            &cfg.libvirt.iso_pool_path,
        ]),
        None,
    )?;
    for step in ["pool-build", "pool-start", "pool-autostart"] {
        run_checked(host, &virsh(&[step, pool]), None)?;
    }
    Ok(())
}

/// Download the pinned Kairos ISO if absent, and verify its checksum.
///
/// The tag makes it readable; the CHECKSUM is what makes a rebuild months from
/// now install the same bytes.
pub fn ensure_kairos_iso(host: &Host, cfg: &SiteConfig) -> Result<()> {
    let dest = format!("{}/kairos-hadron-k0s.iso", cfg.libvirt.iso_pool_path);
    let want = &cfg.kairos.iso_sha256;

    if let Ok(o) = run(host, &["sha256sum".to_string(), dest.clone()], None)
        && o.ok()
        && o.stdout.split_whitespace().next() == Some(want.as_str())
    {
        println!("[{}] Kairos ISO already present and verified", host.name);
        return Ok(());
    }
    println!("[{}] downloading Kairos ISO (~500MB)...", host.name);

    // Download to a TEMP name, verify, then rename into place. Two reasons:
    //
    // 1. PERMISSIONS. libvirt chowns an attached ISO to `qemu:qemu`, so the
    //    admin user cannot overwrite it in place — `curl -o` fails with
    //    "Permission denied" even though the pool directory is group-writable.
    //    Creating a new file and renaming needs only DIRECTORY write.
    // 2. ATOMICITY. Writing straight to the canonical path leaves a truncated
    //    ISO there if the download dies partway — and a half-downloaded image
    //    that merely *exists* is exactly what a later run treats as "present".
    //    Verify first, publish second.
    let tmp = format!("{dest}.tmp");
    let _ = run(host, &["rm".to_string(), "-f".into(), tmp.clone()], None);
    run_checked(
        host,
        &[
            "curl".to_string(),
            "-fL".into(),
            "-o".into(),
            tmp.clone(),
            cfg.kairos.iso_url.clone(),
        ],
        None,
    )?;
    let out = run_checked(host, &["sha256sum".to_string(), tmp.clone()], None)?;
    let actual = out
        .stdout
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string();
    if &actual != want {
        let _ = run(host, &["rm".to_string(), "-f".into(), tmp.clone()], None);
        bail!(
            "[{}] Kairos ISO checksum mismatch: expected {want}, got {actual}",
            host.name
        );
    }
    // Unlinking needs write on the DIRECTORY, not the file — so this works even
    // though the old ISO is owned by qemu.
    let _ = run(host, &["rm".to_string(), "-f".into(), dest.clone()], None);
    run_checked(host, &["mv".to_string(), tmp, dest.clone()], None)?;
    // Non-fatal: libvirt chowns attached ISOs to qemu, so a pre-existing file
    // may not be ours to chmod. mkisofs/curl already create it readable.
    let _ = run(host, &["chmod".to_string(), "0644".into(), dest], None);
    Ok(())
}

// --- timing and retry policy, from provision.py ---------------------------

pub const CREATE_RETRIES: u32 = 3;
pub const SSH_WAIT_TIMEOUT: u64 = 300;
/// Install plus self-reboot takes materially longer than a plain boot.
pub const INSTALL_WAIT_TIMEOUT: u64 = 900;
pub const SSH_WAIT_INTERVAL: u64 = 10;
pub const NODE_READY_TIMEOUT: u64 = 600;

/// One VM as the provisioner sizes it. Per-VM values override fleet defaults.
#[derive(Debug, Clone)]
pub struct Vm {
    pub name: String,
    pub static_ip: String,
    pub hypervisor: String,
    pub bootstrap: bool,
    pub memory_mib: Option<u32>,
    pub vcpu: Option<u32>,
    pub storage_disk_gb: Option<u32>,
}

/// Render the cloud-config and build the seed ISO for one VM.
///
/// The ISO is the ONLY channel into a Kairos node: the installed system has no
/// SSH management path by design (ADR-025), so anything the node needs to know
/// has to be on this disk before it first boots.
pub fn build_seed_iso(
    host: &Host,
    vm: &Vm,
    cfg: &SiteConfig,
    join_token: Option<&str>,
    ssh_key: &str,
) -> Result<()> {
    let rvm = crate::render::Vm {
        name: vm.name.clone(),
        static_ip: vm.static_ip.clone(),
        hypervisor: vm.hypervisor.clone(),
        bootstrap: vm.bootstrap,
        memory_mib: vm.memory_mib,
        vcpu: vm.vcpu,
        storage_disk_gb: vm.storage_disk_gb,
    };
    let keys = crate::render::authorized_keys(cfg, ssh_key)?;
    let user_data = crate::render::cloud_config(cfg, &rvm, join_token, &keys);
    crate::exec::write_file(host, &format!("/tmp/{}-user-data", vm.name), &user_data)?;
    crate::exec::write_file(host, &format!("/tmp/{}-meta-data", vm.name), "")?;

    let iso = format!("{}/{}-cloudinit.iso", cfg.libvirt.iso_pool_path, vm.name);
    // A seed ISO left by a previous life of this node is owned by qemu once
    // libvirt attached it, and mkisofs cannot overwrite a file it cannot
    // open — "Failed to open device: Permission denied" (bug-156, the first
    // `provision --apply` into a fleet with a destroyed node). Unlinking needs
    // write on the directory only, which the libvirt group has.
    let _ = run(host, &["rm".to_string(), "-f".into(), iso.clone()], None);
    run_checked(
        host,
        &[
            "mkisofs".to_string(),
            "-output".into(),
            iso.clone(),
            "-volid".into(),
            "cidata".into(),
            "-joliet".into(),
            "-rock".into(),
            "-graft-points".into(),
            format!("user-data=/tmp/{}-user-data", vm.name),
            format!("meta-data=/tmp/{}-meta-data", vm.name),
        ],
        None,
    )?;
    let _ = run(host, &["chmod".to_string(), "0644".into(), iso], None);
    Ok(())
}

/// Block until the installed system is up on `ip`.
///
/// Kairos POWERS OFF when the install completes; it does not reboot. Waiting
/// for a reboot that never comes is a hang with no error.
pub fn wait_for_install(admin_user: &str, ip: &str, timeout: u64, interval: u64) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout);
    while std::time::Instant::now() < deadline {
        if crate::libvirt::booted_from_disk(admin_user, ip) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_secs(interval));
    }
    false
}

/// Wait for the Kairos installer to finish, which it signals by POWERING THE VM
/// OFF — not by rebooting into the installed system.
///
/// With CD-first boot order (correct during install), Kairos detects that
/// rebooting would land it right back in the installer, so it deliberately
/// powers off instead of looping. The domain goes to `shut off` and stays
/// there. Waiting on SSH or IP here would hang forever.
pub fn wait_for_installer_finish(host: &Host, vm: &Vm, timeout: u64, interval: u64) -> bool {
    let lv = crate::libvirt::Vm::new(&vm.name);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout);
    while std::time::Instant::now() < deadline {
        if crate::libvirt::domain_state(host, &lv) == "shut off" {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_secs(interval));
    }
    false
}

/// Switch to disk-first boot and start the installed system.
///
/// Called only once the installer has finished and powered the VM off, so there
/// is genuinely something bootable on the disk. The domain is already off at
/// that point (that is how Kairos signals completion), so no power cycle is
/// needed — virt-xml's edits apply to the powered-off definition.
pub fn set_boot_disk_first(host: &Host, vm: &Vm, admin_user: &str) -> Result<()> {
    println!(
        "[{}] setting {} to boot from disk first (post-install)...",
        host.name, vm.name
    );
    run_checked(
        host,
        &[
            "virt-xml".to_string(),
            "-c".into(),
            "qemu:///system".into(),
            vm.name.clone(),
            "--edit".into(),
            "--boot".into(),
            "hd,cdrom,menu=off".into(),
        ],
        None,
    )?;
    // Survive a hypervisor reboot. Without this a host restart (including the
    // nightly-update reboots) silently leaves the cluster down — libvirtd comes
    // back but the domains do not.
    run_checked(host, &virsh(&["autostart", &vm.name]), None)?;
    run_checked(host, &virsh(&["start", &vm.name]), None)?;
    if !wait_for_install(
        admin_user,
        &vm.static_ip,
        SSH_WAIT_TIMEOUT,
        SSH_WAIT_INTERVAL,
    ) {
        bail!(
            "[{}] {} did not come up from disk after boot-order change",
            host.name,
            vm.name
        );
    }
    println!(
        "[{}] {} booted into the installed system",
        host.name, vm.name
    );
    Ok(())
}

/// Tear down one VM and delete its own disk — nothing else.
///
/// Deliberately NOT `undefine --remove-all-storage`. That flag deletes every
/// *pool-managed* volume attached to the domain, and read-only CDROMs are not
/// exempt — verified experimentally, not assumed. Since the seed ISOs and the
/// Kairos ISO all live in the `isos` POOL, its blast radius includes the SHARED
/// Kairos ISO whenever that is still attached.
///
/// In practice that was a real latent bug on the retry path: virt-install
/// detaches install media from a *successfully* installed domain, so a normal
/// teardown looked safe — but a FAILED install still has the Kairos ISO
/// attached, so retrying would delete the shared ISO out from under every
/// subsequent VM. It self-healed via `ensure_kairos_iso`'s checksum
/// re-download, which is exactly why it went unnoticed: a silent 500MB
/// re-download per retry.
///
/// ⚠️ NEVER delete pool-wide. An LVM pool may be defined over the SAME volume
/// group that holds the hypervisor's own root LV, in which case `vol-list`
/// lists the HOST'S ROOT FILESYSTEM alongside the VM disks. Only ever delete
/// volumes resolved from a specific domain's disk list, as done here.
pub fn destroy_and_undefine(host: &Host, vm: &Vm) {
    let lv = crate::libvirt::Vm::new(&vm.name);
    // Read the disk list BEFORE undefining — once the domain is gone there is
    // nothing left to ask which volumes were its own.
    let disks = crate::libvirt::disk_volume_paths(host, &lv);
    let _ = run(host, &virsh(&["destroy", &vm.name]), None);
    let _ = run(host, &virsh(&["undefine", &vm.name]), None);
    for path in disks {
        let _ = run(
            host,
            &virsh(&["vol-delete", "--pool", &host.disk_pool, &path]),
            None,
        );
    }
}

/// Bring an already-existing VM back to the desired state.
///
/// Idempotent re-runs should not merely skip existing VMs — they should correct
/// drift. Two things matter for a cluster that must survive host reboots:
/// autostart being set, and the VM actually running.
pub fn reconcile_existing(host: &Host, vm: &Vm, admin_user: &str) {
    let lv = crate::libvirt::Vm::new(&vm.name);
    let info = run(host, &virsh(&["dominfo", &vm.name]), None)
        .map(|o| o.stdout)
        .unwrap_or_default();
    let autostart_disabled = info
        .split("Autostart:")
        .nth(1)
        .and_then(|rest| rest.lines().next())
        .map(|line| line.contains("disable"))
        .unwrap_or(false);
    if autostart_disabled {
        println!(
            "[{}] {}: enabling autostart (was disabled)",
            host.name, vm.name
        );
        let _ = run(host, &virsh(&["autostart", &vm.name]), None);
    }

    let state = crate::libvirt::domain_state(host, &lv);
    if state != "running" {
        println!(
            "[{}] {}: state is {state:?} — starting it",
            host.name, vm.name
        );
        let _ = run(host, &virsh(&["start", &vm.name]), None);
        if wait_for_install(
            admin_user,
            &vm.static_ip,
            SSH_WAIT_TIMEOUT,
            SSH_WAIT_INTERVAL,
        ) {
            println!("[{}] {} is up", host.name, vm.name);
        } else {
            println!(
                "[{}] WARNING: {} started but did not become reachable",
                host.name, vm.name
            );
        }
    } else {
        println!("[{}] {} already running", host.name, vm.name);
    }
}

// --- talking to a node -----------------------------------------------------

/// SSH to a cluster NODE (not a hypervisor), with the options every such call
/// in `provision.py` uses.
///
/// Host-key checking is off deliberately and only here: these calls race
/// machines that are installing or reinstalling, so their host keys
/// legitimately change underneath us. Scoping it to node access keeps it out of
/// hypervisor SSH, which does verify.
pub fn node_ssh(
    admin_user: &str,
    ip: &str,
    connect_timeout: u32,
    cmd: &str,
) -> Result<crate::exec::Output> {
    let out = std::process::Command::new("ssh")
        .args([
            "-o",
            "BatchMode=yes",
            "-o",
            &format!("ConnectTimeout={connect_timeout}"),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            &format!("{admin_user}@{ip}"),
            cmd,
        ])
        .output()?;
    Ok(crate::exec::Output {
        status: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

/// Remove a dead node's etcd member entry from the cluster.
///
/// LOAD-BEARING for retries. A joining node registers itself in etcd early,
/// potentially BEFORE it finishes coming up. If it is then destroyed (a failed
/// attempt, a rebuild), its member entry survives as a ghost. With 2 members
/// and one a ghost, etcd can never reach a majority — the survivor loops
/// elections forever, the API server wedges, and etcd cannot even remove the
/// ghost because *removal itself requires quorum*. That deadlock bricked the
/// cluster once during this build and needed a full wipe to recover.
///
/// So: always prune before recreating a node. Best-effort — if the cluster is
/// healthy and has no such member, this is a harmless no-op.
pub fn etcd_prune(admin_user: &str, bootstrap_host: &Host, bootstrap_ip: &str, dead: &Vm) {
    let listed = match node_ssh(admin_user, bootstrap_ip, 10, "sudo k0s etcd member-list") {
        Ok(o) if o.ok() => o.stdout,
        _ => return,
    };
    if !listed.contains(&dead.static_ip) {
        return;
    }
    println!(
        "[{}] pruning stale etcd member for {}...",
        bootstrap_host.name, dead.name
    );
    let _ = node_ssh(
        admin_user,
        bootstrap_ip,
        10,
        &format!("sudo k0s etcd leave --peer-address {}", dead.static_ip),
    );
}

/// `sudo k0s kubectl <args>` on a node that is still alive. Everything
/// Longhorn-related during a roll goes through the token donor, never a
/// local kubeconfig: the node being replaced may be the one it points at.
fn k0s_kubectl(admin_user: &str, ip: &str, args: &str) -> Result<crate::exec::Output> {
    node_ssh(admin_user, ip, 10, &format!("sudo k0s kubectl {args}"))
}

fn k0s_kubectl_json(admin_user: &str, ip: &str, args: &str) -> Option<serde_json::Value> {
    let out = k0s_kubectl(admin_user, ip, &format!("{args} -o json")).ok()?;
    if !out.ok() {
        return None;
    }
    serde_json::from_str(&out.stdout).ok()
}

/// Delete a dead node's Node object so pods reschedule and the scheduler
/// stops counting it.
///
/// Longhorn KEEPS its own `nodes.longhorn.io` record regardless (proven
/// five times out of five on the 2026-09-16 roll — the two-minute wait this
/// used to do never once succeeded), so the re-created node's disk comes
/// back with the old UUID on record. That is [`readmit_longhorn_disk`]'s
/// job after the join, not something to wait for here.
pub fn forget_node(admin_user: &str, donor_host: &Host, donor_ip: &str, dead: &Vm) {
    println!(
        "[{}] removing the Node object for {}...",
        donor_host.name, dead.name
    );
    let _ = node_ssh(
        admin_user,
        donor_ip,
        90,
        &format!(
            "sudo k0s kubectl delete node {} --ignore-not-found --timeout=60s",
            dead.name
        ),
    );
}

/// Release every volume still attached to a node that no longer exists
/// (bug-170). With the Node gone, its pods are collected at once and
/// reschedule — onto a `Multi-Attach error`, because the attach/detach
/// controller waits six minutes for a kubelet that will never answer to
/// confirm the unmount. Deleting the VolumeAttachment objects makes the CSI
/// attacher unpublish now; a single-writer tenant is back in seconds
/// instead of serving 500s for the wait. Best-effort: nothing here can make
/// the roll worse than the wait it replaces.
pub fn detach_dead_node_volumes(admin_user: &str, donor_host: &Host, donor_ip: &str, dead: &Vm) {
    let Some(vas) = k0s_kubectl_json(admin_user, donor_ip, "get volumeattachments") else {
        return;
    };
    let names = crate::longhorn::attachments_on_node(&vas, &dead.name);
    if names.is_empty() {
        return;
    }
    println!(
        "[{}] releasing {} volume attachment(s) from {}...",
        donor_host.name,
        names.len(),
        dead.name
    );
    let _ = k0s_kubectl(
        admin_user,
        donor_ip,
        &format!("delete volumeattachment {} --wait=false", names.join(" ")),
    );
}

/// How long k0s gets to finish restarting the konnectivity agents after a
/// controller leaves or joins (bug-215). On 2026-10-27 the rollout took about
/// two minutes on five nodes; five gives that a wide margin.
pub const KONNECTIVITY_SETTLE_TIMEOUT: u64 = 300;

/// Attempts at a Longhorn write that fails in the konnectivity window, and the
/// pause between them: five minutes in all, on top of the settle wait. One
/// minute was not enough: on 2026-11-29 k0s re-rolled the agents after the
/// settle wait returned, and the last one was ready about eight minutes after
/// the node left (bug-249).
const NO_AGENT_ATTEMPTS: u32 = 30;
const NO_AGENT_RETRY_SECS: u64 = 10;

/// Wait for k0s to finish rolling the konnectivity agents (bug-215).
///
/// Every controller leave or join makes k0s rewrite the konnectivity-agent
/// DaemonSet and restart every agent. Until they reconnect an API server can
/// have no agent, and a call through a Longhorn webhook fails with `No agent
/// available`. On 2026-10-27 that silently left a destroyed node's replica
/// records in place, and halted the next node's disk re-admit.
///
/// This narrows the window rather than closing it: k0s may rewrite the
/// DaemonSet a moment AFTER this returns. The guarantee comes from each
/// Longhorn write retrying that error and the roll re-reading what it
/// changed, which is why both exist.
pub fn wait_konnectivity_settled(
    admin_user: &str,
    donor_host: &Host,
    donor_ip: &str,
) -> Result<()> {
    println!(
        "[{}] waiting for the konnectivity agents to settle...",
        donor_host.name
    );
    let out = k0s_kubectl(
        admin_user,
        donor_ip,
        &format!(
            "-n kube-system rollout status ds/konnectivity-agent --timeout={KONNECTIVITY_SETTLE_TIMEOUT}s"
        ),
    )?;
    if !out.ok() {
        bail!(
            "konnectivity agents did not settle within {KONNECTIVITY_SETTLE_TIMEOUT}s: {}",
            out.stderr.trim()
        );
    }
    Ok(())
}

/// `k0s_kubectl` for a Longhorn WRITE: retried while the error is the
/// konnectivity window (bug-215), returned as-is otherwise so the caller judges
/// a real refusal on its merits.
fn longhorn_write(admin_user: &str, ip: &str, args: &str) -> Result<crate::exec::Output> {
    let mut attempt = 1;
    loop {
        let out = k0s_kubectl(admin_user, ip, args)?;
        if out.ok()
            || !crate::longhorn::is_konnectivity_gap(&out.stderr)
            || attempt >= NO_AGENT_ATTEMPTS
        {
            return Ok(out);
        }
        println!(
            "    konnectivity not settled yet; retrying in {NO_AGENT_RETRY_SECS}s ({attempt}/{NO_AGENT_ATTEMPTS})"
        );
        std::thread::sleep(std::time::Duration::from_secs(NO_AGENT_RETRY_SECS));
        attempt += 1;
    }
}

/// Delete the Longhorn Replica records left on a node the roll has destroyed
/// (bug-201). Its storage disk went with it, so each record describes data that
/// no longer exists — and for a detached volume, one that blocks attach.
///
/// Safe by construction: it runs only AFTER the roll's last-replica guard has
/// proven every volume keeps a live copy elsewhere, and it names only replicas
/// whose node is the one just destroyed.
///
/// CHECKED, NOT ASSUMED (bug-215). The first version discarded the delete's
/// result, so a delete refused in the konnectivity window printed "forgetting
/// 3 Longhorn replica record(s)" and changed nothing. Now the delete retries
/// that error, any other refusal is an error, and the records are re-read
/// afterwards: any record on the dead node whose deletion was not accepted is
/// an error the roll halts on, rather than a volume that cannot attach later.
pub fn forget_dead_node_replicas(
    admin_user: &str,
    donor_host: &Host,
    donor_ip: &str,
    dead: &Vm,
) -> Result<()> {
    // `None` only when this cluster has no Longhorn at all; any other failure
    // to list is an error, because "could not look" is not "nothing there".
    let read = || -> Result<Option<serde_json::Value>> {
        let out = k0s_kubectl(
            admin_user,
            donor_ip,
            "-n longhorn-system get replicas.longhorn.io -o json",
        )?;
        if !out.ok() {
            if out.stderr.contains("doesn't have a resource type") {
                return Ok(None);
            }
            bail!("could not list Longhorn replicas: {}", out.stderr.trim());
        }
        serde_json::from_str(&out.stdout)
            .map(Some)
            .context("Longhorn replica list was not JSON")
    };
    let Some(rs) = read()? else {
        return Ok(());
    };
    let names = crate::longhorn::replicas_on_node(&rs, &dead.name);
    if names.is_empty() {
        return Ok(());
    }
    println!(
        "[{}] forgetting {} Longhorn replica record(s) on {}...",
        donor_host.name,
        names.len(),
        dead.name
    );
    let out = longhorn_write(
        admin_user,
        donor_ip,
        &format!(
            "-n longhorn-system delete replicas.longhorn.io {} --wait=false --ignore-not-found",
            names.join(" ")
        ),
    )?;
    if !out.ok() {
        bail!("delete refused: {}", out.stderr.trim());
    }
    let after = read()?.context("Longhorn replicas vanished as a resource type mid-roll")?;
    let survivors = crate::longhorn::undeleted_replicas_on_node(&after, &dead.name);
    if !survivors.is_empty() {
        bail!(
            "{} replica record(s) on {} survived the delete: {}",
            survivors.len(),
            dead.name,
            survivors.join(" ")
        );
    }
    println!("    all {} record(s) deleted", names.len());
    Ok(())
}

/// How long a re-added disk gets to come up Ready and Schedulable.
pub const DISK_ADMIT_TIMEOUT: u64 = 120;

/// How long Longhorn gets to judge a rejoined node's disk at all — to report
/// it stale (then it is re-admitted) or Ready (then nothing is needed). On the
/// 2026-10-23 roll the verdict arrived within about two minutes of the node
/// going Ready; five gives that a wide margin before the roll halts.
pub const DISK_VERDICT_TIMEOUT: u64 = 300;

/// Re-admit a re-created node's Longhorn disk (bug-154), or confirm it needs
/// nothing. Longhorn's node CR outlives the node and keeps the destroyed
/// disk's UUID, so the fresh disk at the same path is refused with
/// `record diskUUID doesn't match the one on the disk` and no replica is
/// ever rebuilt there. The three-patch procedure that fixes it — evict the
/// entry, remove it, re-add the path under a NEW key with the SAME
/// `storageReserved` — was run by hand on every node of the first two
/// rolls. Now it is a step.
pub fn readmit_longhorn_disk(
    admin_user: &str,
    donor_host: &Host,
    donor_ip: &str,
    node: &Vm,
) -> Result<()> {
    use crate::longhorn;
    let cr = format!("-n longhorn-system nodes.longhorn.io {}", node.name);
    let get = |args: &str| k0s_kubectl_json(admin_user, donor_ip, &format!("get {cr}{args}"));
    let Some(first) = get("") else {
        // No Longhorn, or no record for this node: nothing to re-admit.
        return Ok(());
    };
    // WAIT FOR A VERDICT (bug-202). The node CR is read right after the node
    // rejoins, which is before longhorn-manager on it has looked at the new
    // disk — so the first read is usually NEITHER stale NOR admitted. The
    // first version took that silence for "nothing to do" and returned Ok,
    // on every node of the 2026-10-23 roll; each disk then sat refused, and by
    // the second node the volumes had nowhere left to rebuild. Not judged yet
    // is not judged fine: poll until the disk is one or the other, and halt
    // the roll if Longhorn never says.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(DISK_VERDICT_TIMEOUT);
    let mut before = first;
    let stale = loop {
        if let Some(st) = longhorn::stale_disk(&before) {
            break st;
        }
        // Admitted SINCE the node came back — a Ready left over from the
        // destroyed disk would otherwise read as done (bug-202).
        if longhorn::disk_admitted_since_return(&before) {
            println!("    longhorn disk on {} already admitted", node.name);
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            bail!(
                "Longhorn gave no verdict on {}'s disk within {DISK_VERDICT_TIMEOUT}s \
                 (neither stale nor admitted); a disk nobody has judged is not a disk \
                 replicas can use",
                node.name
            );
        }
        std::thread::sleep(std::time::Duration::from_secs(5));
        if let Some(n) = get("") {
            before = n;
        }
    };
    println!(
        "[{}] re-admitting {}'s longhorn disk (stale record {}, reserved {})...",
        donor_host.name, node.name, stale.key, stale.storage_reserved
    );
    // Through the Longhorn webhook, so retried across the konnectivity window
    // (bug-215): on 2026-10-27 s2-vm2's evict patch hit `No agent available`
    // and the roll halted on an error that would have cleared in a minute.
    let patch = |body: &str| -> Result<crate::exec::Output> {
        longhorn_write(
            admin_user,
            donor_ip,
            &format!(
                "patch {cr} --type=json -p {}",
                crate::exec::shell_quote(body)
            ),
        )
    };
    let out = patch(&longhorn::evict_patch(&stale.key))?;
    if !out.ok() {
        bail!("evict patch refused: {}", out.stderr.trim());
    }
    std::thread::sleep(std::time::Duration::from_secs(15));
    let out = patch(&longhorn::remove_patch(&stale.key))?;
    if !out.ok() {
        bail!("remove patch refused: {}", out.stderr.trim());
    }
    for _ in 0..6 {
        if !get("").is_some_and(|n| longhorn::has_disk_status(&n)) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
    let new_key = longhorn::new_disk_key(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    );
    let readd = longhorn::readd_patch(&new_key, stale.storage_reserved);
    let mut last = String::new();
    let mut added = false;
    for _ in 0..5 {
        let out = patch(&readd)?;
        if out.ok() {
            added = true;
            break;
        }
        last = out.stderr.trim().to_string();
        if !longhorn::is_syncing_error(&last) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
    if !added {
        bail!("re-add patch refused: {last}");
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(DISK_ADMIT_TIMEOUT);
    while std::time::Instant::now() < deadline {
        if get("").is_some_and(|n| longhorn::disk_admitted(&n)) {
            println!("    longhorn admitted {}'s disk as {new_key}", node.name);
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
    bail!(
        "disk {new_key} on {} not Ready+Schedulable after {DISK_ADMIT_TIMEOUT}s",
        node.name
    )
}

/// Map node name -> Ready, as the cluster currently sees it.
///
/// Queried through `k0s kubectl` on the bootstrap node rather than a local
/// kubectl, deliberately: after a full teardown there is no local kubeconfig
/// (and a stale one points at a node that no longer exists), so depending on
/// one would make this fail for reasons unrelated to cluster health.
///
/// `None` if the API server cannot be reached or its answer cannot be parsed —
/// a transient state during a rebuild, not an error. Callers keep polling.
pub fn node_ready_states(
    admin_user: &str,
    bootstrap_ip: &str,
) -> Option<std::collections::BTreeMap<String, bool>> {
    let out = node_ssh(
        admin_user,
        bootstrap_ip,
        10,
        "sudo k0s kubectl get nodes -o json",
    )
    .ok()?;
    if !out.ok() {
        return None;
    }
    let payload: serde_json::Value = serde_json::from_str(&out.stdout).ok()?;
    let mut states = std::collections::BTreeMap::new();
    for node in payload.get("items")?.as_array()? {
        let Some(name) = node.pointer("/metadata/name").and_then(|v| v.as_str()) else {
            continue;
        };
        let ready = node
            .pointer("/status/conditions")
            .and_then(|c| c.as_array())
            .map(|cs| {
                cs.iter().any(|c| {
                    c.get("type").and_then(|v| v.as_str()) == Some("Ready")
                        && c.get("status").and_then(|v| v.as_str()) == Some("True")
                })
            })
            .unwrap_or(false);
        states.insert(name.to_string(), ready);
    }
    Some(states)
}

/// Block until every expected node is registered AND Ready.
///
/// `create_vm` returns as soon as a VM is running its installed system, but k0s
/// then takes roughly another 45-60s to register that node with the API server.
/// Without this poll the run exits while the cluster is still converging, so an
/// immediate `kubectl get nodes` shows fewer nodes than were built — which
/// looks exactly like a failed build. The destroy-and-rebuild gate has to
/// distinguish "still coming up" from "genuinely broken", and only a poll can.
///
/// Errors on timeout, naming what was missing or NotReady, so an unattended run
/// fails loudly instead of reporting a false success.
pub fn wait_for_nodes_ready(
    admin_user: &str,
    bootstrap_ip: &str,
    expected: &[String],
    timeout: u64,
    interval: u64,
) -> Result<()> {
    println!("=== waiting for {} nodes to be Ready ===", expected.len());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout);
    let mut last_report: Option<(Vec<String>, Vec<String>)> = None;
    while std::time::Instant::now() < deadline {
        if let Some(states) = node_ready_states(admin_user, bootstrap_ip) {
            let missing: Vec<String> = expected
                .iter()
                .filter(|n| !states.contains_key(*n))
                .cloned()
                .collect();
            let not_ready: Vec<String> = expected
                .iter()
                .filter(|n| states.get(*n) == Some(&false))
                .cloned()
                .collect();
            if missing.is_empty() && not_ready.is_empty() {
                println!("all {} nodes Ready", expected.len());
                return Ok(());
            }
            // Only print when the picture changes, so a long wait does not bury
            // the real output in identical status lines.
            let report = (missing.clone(), not_ready.clone());
            if last_report.as_ref() != Some(&report) {
                let mut pending: Vec<String> = missing
                    .iter()
                    .map(|n| format!("{n} (unregistered)"))
                    .collect();
                pending.extend(not_ready.iter().map(|n| format!("{n} (NotReady)")));
                println!("  waiting on: {}", pending.join(", "));
                last_report = Some(report);
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(interval));
    }
    let states = node_ready_states(admin_user, bootstrap_ip).unwrap_or_default();
    let missing: Vec<&String> = expected
        .iter()
        .filter(|n| !states.contains_key(*n))
        .collect();
    let not_ready: Vec<&String> = expected
        .iter()
        .filter(|n| states.get(*n) == Some(&false))
        .collect();
    bail!(
        "nodes did not all become Ready within {timeout}s — unregistered: {:?}, NotReady: {:?}",
        missing,
        not_ready
    );
}

/// Wait until k0s on the bootstrap node can actually serve requests.
///
/// `COS_ACTIVE` in /proc/cmdline proves the INSTALLED OS is running. It says
/// nothing about k0s, which takes appreciably longer — so minting a join token
/// immediately after the bootstrap VM boots is a race:
///
/// ```text
/// Error: failed to get k0s status: ... dial unix /run/k0s/status.sock:
/// connect: no such file or directory
/// ```
///
/// "The OS is up" is not "the service is up" — the same class of mistake as
/// treating SSH reachability as proof the install had finished.
pub fn wait_for_k0s_ready(admin_user: &str, ip: &str, timeout: u64, interval: u64) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout);
    while std::time::Instant::now() < deadline {
        if node_ssh(admin_user, ip, 5, "sudo k0s status")
            .map(|o| o.ok())
            .unwrap_or(false)
        {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_secs(interval));
    }
    false
}

/// The Pod Security labels k0s-autopilot must carry: privileged/baseline,
/// mirroring kube-system (autopilot updates node binaries and needs host
/// access). Public so the verifier can assert the same set it enforces.
pub const AUTOPILOT_POD_SECURITY_LABELS: &[(&str, &str)] = &[
    ("pod-security.kubernetes.io/enforce", "privileged"),
    ("pod-security.kubernetes.io/warn", "baseline"),
    ("pod-security.kubernetes.io/audit", "baseline"),
];

/// Labels k0s-autopilot must NOT carry. `enforce-version` is pinned once, in
/// the API server's default (ADR-212); a namespace carrying its own overrides
/// the pin. Removed explicitly because `--overwrite` only adds and replaces:
/// a namespace labelled before ADR-212 keeps `latest` otherwise.
pub const AUTOPILOT_REMOVED_LABELS: &[&str] = &["pod-security.kubernetes.io/enforce-version"];

/// Label the k0s-autopilot namespace AFTER the cluster is up.
///
/// THIS IS THE ONLY OWNER OF THESE LABELS. There used to be a rendered
/// manifest stack, `/var/lib/k0s/manifests/namespace-labels/`, declaring the
/// same Namespace with the labels. Two owners of one object: autopilot's own
/// stack applies the Namespace without them, its three-way merge therefore
/// stripped them, the `require-pss-labels` admission policy denied that, and
/// the whole autopilot stack failed and retried every 30 seconds — with k0s's
/// applier re-annotating its in-memory resources on every retry until the
/// leader's supervisor process ran out of memory (bug-150, ADR-191: nodes
/// hung one after another for a night and a morning). The stack is gone.
///
/// Labels set with `kubectl label` live only in the object, not in any
/// stack's last-applied record, so neither applier's patch touches them and
/// the admission policy stays satisfied. Applied once every node is Ready and
/// autopilot has finished starting; `--overwrite` makes it idempotent; the
/// read-back turns a silently ignored label into a failed build rather than a
/// finding the next morning.
pub fn enforce_autopilot_pod_security(admin_user: &str, bootstrap_ip: &str) -> Result<()> {
    println!("=== k0s-autopilot: Pod Security labels ===");
    let pairs: Vec<String> = AUTOPILOT_POD_SECURITY_LABELS
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    // `key-` removes a label; on a namespace without it kubectl reports
    // "not found" and still exits 0, so the step stays idempotent.
    let removals: Vec<String> = AUTOPILOT_REMOVED_LABELS
        .iter()
        .map(|k| format!("{k}-"))
        .collect();
    let cmd = format!(
        "sudo k0s kubectl label namespace k0s-autopilot --overwrite {} {}",
        pairs.join(" "),
        removals.join(" ")
    );
    let out = node_ssh(admin_user, bootstrap_ip, 10, &cmd)?;
    if !out.ok() {
        bail!("labelling k0s-autopilot failed: {}", out.stderr.trim());
    }
    let check = node_ssh(
        admin_user,
        bootstrap_ip,
        10,
        "sudo k0s kubectl get namespace k0s-autopilot -o jsonpath='{.metadata.labels}'",
    )?;
    for (k, v) in AUTOPILOT_POD_SECURITY_LABELS {
        let want = format!("\"{k}\":\"{v}\"");
        if !check.stdout.contains(&want) {
            bail!(
                "k0s-autopilot is missing {k}={v} after labelling: {}",
                check.stdout.trim()
            );
        }
    }
    for k in AUTOPILOT_REMOVED_LABELS {
        if check.stdout.contains(&format!("\"{k}\"")) {
            bail!(
                "k0s-autopilot still carries {k} after labelling: {}",
                check.stdout.trim()
            );
        }
    }
    println!(
        "k0s-autopilot: {} labels asserted",
        AUTOPILOT_POD_SECURITY_LABELS.len()
    );
    Ok(())
}

/// Generate a CONTROLLER-role join token on the bootstrap node.
///
/// Every node in this cluster is a controller (all-controllers design), so
/// `--role controller`, not the more commonly documented worker role.
pub fn generate_join_token(admin_user: &str, host: &Host, vm: &Vm, expiry: &str) -> Result<String> {
    println!(
        "[{}] generating controller join token on {}...",
        host.name, vm.name
    );
    let out = node_ssh(
        admin_user,
        &vm.static_ip,
        10,
        &format!("sudo k0s token create --role controller --expiry {expiry}"),
    )?;
    if !out.ok() {
        bail!(
            "failed to generate join token on {}: {}",
            vm.name,
            out.stderr
        );
    }
    let token = out
        .stdout
        .trim()
        .lines()
        .last()
        .unwrap_or("")
        .trim()
        .to_string();
    if token.is_empty() {
        bail!("got an empty join token from {}", vm.name);
    }
    Ok(token)
}

/// Create, install and boot one VM, retrying a failed install.
///
/// Retries because the Kairos installer is not perfectly reliable — a failed
/// attempt leaves a defined domain and its disks behind, so each retry cleans
/// up first. Boot order is flipped to disk-first only AFTER something is
/// installed, or the node would boot the installer again forever.
#[allow(clippy::too_many_arguments)]
pub fn create_vm(
    host: &Host,
    vm: &Vm,
    cfg: &SiteConfig,
    join_token: Option<&str>,
    ssh_key: &str,
    admin_user: &str,
    bootstrap_pair: Option<(&Host, &str)>,
) -> Result<()> {
    let lv = crate::libvirt::Vm::new(&vm.name);
    if crate::libvirt::vm_exists(host, &lv) {
        reconcile_existing(host, vm, admin_user);
        return Ok(());
    }

    // Per-VM override, else the fleet default. 0 means no second disk at all.
    let storage_gb = vm.storage_disk_gb.unwrap_or(cfg.defaults.storage_disk_gb);

    for attempt in 1..=CREATE_RETRIES {
        let extra = if storage_gb > 0 {
            format!(" with a {storage_gb}GB storage disk")
        } else {
            String::new()
        };
        println!(
            "[{}] creating {} (attempt {attempt}/{CREATE_RETRIES}){extra}...",
            host.name, vm.name
        );
        build_seed_iso(host, vm, cfg, join_token, ssh_key)?;

        let mut argv: Vec<String> = vec![
            "virt-install".into(),
            "--connect".into(),
            "qemu:///system".into(),
            "--name".into(),
            vm.name.clone(),
            "--memory".into(),
            vm.memory_mib.unwrap_or(cfg.defaults.memory_mib).to_string(),
            "--vcpus".into(),
            vm.vcpu.unwrap_or(cfg.defaults.vcpu).to_string(),
            "--cpu".into(),
            "host-passthrough".into(),
            "--disk".into(),
            format!(
                "pool={},size={},bus=virtio",
                host.disk_pool, cfg.defaults.disk_gb
            ),
        ];
        // Dedicated Longhorn disk (ADR-050), attached as vdb when sized.
        // Omitted entirely when 0, so a node built without it is not silently
        // different — Longhorn simply finds no disk to claim.
        if storage_gb > 0 {
            argv.push("--disk".into());
            argv.push(format!(
                "pool={},size={storage_gb},bus=virtio",
                host.disk_pool
            ));
        }
        argv.extend([
            "--cdrom".to_string(),
            format!("{}/kairos-hadron-k0s.iso", cfg.libvirt.iso_pool_path),
            "--disk".into(),
            format!(
                "device=cdrom,bus=sata,path={}/{}-cloudinit.iso",
                cfg.libvirt.iso_pool_path, vm.name
            ),
            "--network".into(),
            format!("bridge={},model=virtio", cfg.network.bridge),
            "--os-variant".into(),
            "generic".into(),
            "--graphics".into(),
            "none".into(),
            "--console".into(),
            "pty,target_type=serial".into(),
            "--noautoconsole".into(),
        ]);
        run_checked(host, &argv, None)?;

        // Boot order is deliberately NOT touched here. virt-install already
        // sets the correct order for a FRESH install (CD bootindex=1, disk
        // bootindex=2), and the disk at this point is blank and never written.
        // Forcing "hd first" before anything is installed makes SeaBIOS try to
        // boot an empty disk and halt outright (observed as a frozen vCPU at
        // EIP=0xb78c, HLT=1) rather than falling through to the CD. That
        // misplaced "fix" — correct in itself, but applied at the wrong point
        // in the VM lifecycle — was the real cause of what looked for a long
        // time like intermittent, tool-specific flakiness.
        println!(
            "[{}] waiting for {} installer to finish (VM powers itself off)...",
            host.name, vm.name
        );
        if wait_for_installer_finish(host, vm, INSTALL_WAIT_TIMEOUT, SSH_WAIT_INTERVAL) {
            println!("[{}] {} install complete", host.name, vm.name);
            set_boot_disk_first(host, vm, admin_user)?;
            return Ok(());
        }

        println!(
            "[{}] {} install did not complete within {INSTALL_WAIT_TIMEOUT}s — destroying and retrying",
            host.name, vm.name
        );
        destroy_and_undefine(host, vm);
        // A failed joining node may already have registered itself in etcd
        // before dying. Left behind, that ghost member permanently breaks
        // quorum — see etcd_prune.
        if let Some((bhost, bip)) = bootstrap_pair {
            etcd_prune(admin_user, bhost, bip, vm);
        }
    }
    bail!(
        "[{}] {} failed to come up after {CREATE_RETRIES} attempts",
        host.name,
        vm.name
    )
}

/// The admin credentials land under the same context name `client-cert`
/// minting reads them from — one name, declared once.
use crate::client_cert::BREAK_GLASS_CONTEXT;

/// Merge the cluster, user and context from a `k0s kubeconfig admin` document
/// into an existing kubeconfig, all three under the name `break-glass`.
///
/// Pure: takes and returns text, so the shape of the result is testable
/// without a cluster. Every other entry in `existing` is kept as it is —
/// that is the whole point (see `refresh_client_access`).
pub fn merge_break_glass(existing: &str, admin: &str) -> Result<String> {
    use crate::yaml::{self, Mapping, Value};

    let admin: Value = yaml::from_str(admin).context("admin kubeconfig is not yaml")?;
    let first = |key: &str, inner: &str| -> Result<Value> {
        admin
            .get(key)
            .and_then(Value::as_array)
            .and_then(|s| s.first())
            .and_then(|e| e.get(inner))
            .cloned()
            .with_context(|| format!("admin kubeconfig has no {key}[0].{inner}"))
    };
    let cluster = first("clusters", "cluster")?;
    let user = first("users", "user")?;

    let mut doc: Value = if existing.trim().is_empty() {
        Value::Object(Mapping::new())
    } else {
        yaml::from_str(existing).context("existing kubeconfig is not yaml")?
    };
    let map = doc
        .as_object_mut()
        .context("existing kubeconfig is not a mapping")?;
    map.entry("apiVersion").or_insert_with(|| Value::from("v1"));
    map.entry("kind").or_insert_with(|| Value::from("Config"));

    // Replace the entry named break-glass in a named list, or append it.
    let mut upsert = |list: &str, inner: &str, body: Value| -> Result<()> {
        let mut entry = Mapping::new();
        entry.insert("name".into(), Value::from(BREAK_GLASS_CONTEXT));
        entry.insert(inner.to_string(), body);
        let entry = Value::Object(entry);
        let seq = map
            .entry(list)
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .with_context(|| format!("kubeconfig: {list} is not a list"))?;
        match seq
            .iter_mut()
            .find(|e| e.get("name").and_then(Value::as_str) == Some(BREAK_GLASS_CONTEXT))
        {
            Some(slot) => *slot = entry,
            None => seq.push(entry),
        }
        Ok(())
    };
    upsert("clusters", "cluster", cluster)?;
    upsert("users", "user", user)?;
    let mut ctx = Mapping::new();
    ctx.insert("cluster".into(), Value::from(BREAK_GLASS_CONTEXT));
    ctx.insert("user".into(), Value::from(BREAK_GLASS_CONTEXT));
    upsert("contexts", "context", Value::Object(ctx))?;

    // Leave the operator where they were, unless "where they were" no longer
    // exists — a first-ever kubeconfig, or a context someone deleted.
    let current_exists = map
        .get("current-context")
        .and_then(Value::as_str)
        .map(|cur| {
            map.get("contexts")
                .and_then(Value::as_array)
                .map(|s| {
                    s.iter()
                        .any(|e| e.get("name").and_then(Value::as_str) == Some(cur))
                })
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if !current_exists {
        map.insert("current-context".into(), Value::from(BREAK_GLASS_CONTEXT));
    }

    yaml::to_string(&doc).context("kubeconfig re-serialises")
}

/// Make the OPERATOR'S OWN tooling work again after a rebuild.
///
/// A rebuild leaves two pieces of stale client-side state, and both bit
/// repeatedly before this was automated:
///
/// 1. **known_hosts** — rebuilt VMs present new SSH host keys at the same IPs,
///    so any later `ssh` fails with a host-key mismatch. The provisioner's own
///    probes pass `StrictHostKeyChecking=no`, so they never notice; it is the
///    human who hits it afterwards.
/// 2. **kubeconfig** — the new cluster has a new CA at the same IP, so an
///    existing `~/.kube/config` fails with
///    `x509: certificate signed by unknown authority ... "kubernetes-ca"`.
///
/// Neither is cluster state, which is exactly why they kept getting forgotten:
/// the cluster is genuinely fine and only the workstation is wrong. But
/// "reproducible" has to mean the environment works after a rebuild, not just
/// that the pods are Running.
///
/// THE ADMIN KUBECONFIG IS MERGED IN AS `break-glass`, NEVER WRITTEN OVER THE
/// FILE. This used to replace `~/.kube/config` wholesale, which is fine the
/// morning after a rebuild (every cert in it is dead anyway) and wrong after a
/// ROLL, where the CA is unchanged: the scoped `brad`, `hypervisor-update` and
/// `break-glass` contexts vanished, the operator was left on cluster-admin as
/// the current context, and posture-check — which asserts through
/// `--context brad` on purpose (ADR-071) — failed all eight kubectl queries
/// the next morning (bug-165, 2026-09-15). Merging keeps every other context
/// as it is; a rebuild's dead certs are re-minted by `client-cert`, which
/// overwrites its own entries. `current-context` is only set when the file
/// has none, or names a context that no longer exists.
/// The known_hosts lines for these nodes, as `ssh-keyscan` sees them from
/// here. One scan, from one vantage, then the same lines go to every host —
/// so every hypervisor trusts the same key, rather than each one accepting
/// whatever it is shown first.
pub fn scan_host_keys(node_ips: &[String]) -> Vec<String> {
    let mut lines = Vec::new();
    for ip in node_ips {
        if let Ok(scan) = std::process::Command::new("ssh-keyscan")
            .args(["-t", "ed25519", ip])
            .output()
        {
            let text = String::from_utf8_lossy(&scan.stdout);
            if scan.status.success() {
                lines.extend(
                    text.lines()
                        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
                        .map(str::to_string),
                );
            }
        }
    }
    lines
}

/// The command that replaces these nodes' entries in the calling user's
/// `~/.ssh/known_hosts` with the lines on stdin. Argv, not a shell string:
/// the addresses are positional parameters, never interpolated.
pub fn known_hosts_argv(node_ips: &[String]) -> Vec<String> {
    let mut argv = vec![
        "sh".to_string(),
        "-c".to_string(),
        "umask 077; mkdir -p ~/.ssh; for ip in \"$@\"; do ssh-keygen -R \"$ip\" >/dev/null 2>&1; done; cat >> ~/.ssh/known_hosts".to_string(),
        "known_hosts".to_string(),
    ];
    argv.extend(node_ips.iter().cloned());
    argv
}

/// Install the scanned lines on one host — the local one or a peer over ssh.
pub fn install_host_keys(host: &Host, node_ips: &[String], lines: &[String]) -> Result<()> {
    let input = lines.join("\n") + "\n";
    crate::exec::run_checked(host, &known_hosts_argv(node_ips), Some(&input))?;
    Ok(())
}

pub fn refresh_client_access(
    admin_user: &str,
    bootstrap_ip: &str,
    node_ips: &[String],
    hosts: &[Host],
) -> Result<()> {
    println!("=== refreshing client access (known_hosts + kubeconfig) ===");
    let home = std::env::var("HOME").unwrap_or_default();

    // A rebuilt node has a new host key; every hypervisor that probes it
    // must learn that key, not only the one this ran from. Until v0.2.9 only
    // the local known_hosts was refreshed, and the peer's nightly check lost
    // its vantage on every rebuilt node — silently, as an info line (bug-177).
    let lines = scan_host_keys(node_ips);
    if lines.is_empty() {
        println!(
            "  WARNING: ssh-keyscan returned nothing for {} nodes — known_hosts left alone",
            node_ips.len()
        );
    } else {
        for host in hosts {
            match install_host_keys(host, node_ips, &lines) {
                Ok(()) => println!(
                    "  known_hosts on {}: {} nodes refreshed",
                    host.name,
                    node_ips.len()
                ),
                Err(e) => println!("  WARNING: known_hosts on {} not refreshed: {e}", host.name),
            }
        }
    }

    let out = node_ssh(admin_user, bootstrap_ip, 10, "sudo k0s kubeconfig admin")?;
    // Validate before overwriting: clobbering a working kubeconfig with an
    // error message would turn a transient fetch failure into a broken
    // workstation.
    if !out.ok() || !out.stdout.contains("client-certificate-data") {
        println!("  WARNING: could not fetch a valid kubeconfig — leaving the existing one alone");
        println!(
            "  fix manually: ssh {admin_user}@{bootstrap_ip} 'sudo k0s kubeconfig admin' > ~/.kube/config"
        );
        return Ok(());
    }

    let kube_dir = std::path::Path::new(&home).join(".kube");
    std::fs::create_dir_all(&kube_dir)?;
    let kube_config = kube_dir.join("config");
    let existing = if kube_config.exists() {
        let stamp = std::process::Command::new("date")
            .arg("+%Y%m%d-%H%M%S")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        let backup = kube_dir.join(format!("config.bak.{stamp}"));
        let _ = std::fs::copy(&kube_config, &backup);
        std::fs::read_to_string(&kube_config)?
    } else {
        String::new()
    };
    let merged = merge_break_glass(&existing, &out.stdout)?;
    std::fs::write(&kube_config, merged)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&kube_config, std::fs::Permissions::from_mode(0o600));
    }
    println!(
        "  kubeconfig: admin credentials merged as context {BREAK_GLASS_CONTEXT} in {}",
        kube_config.display()
    );

    // Prove it actually works rather than assuming. A kubeconfig that parses
    // but cannot authenticate looks identical to a good one on disk.
    match std::process::Command::new("kubectl")
        .args([
            "--context",
            BREAK_GLASS_CONTEXT,
            "get",
            "nodes",
            "--no-headers",
        ])
        .output()
    {
        Ok(c) if c.status.success() => println!(
            "  kubectl verified: {} nodes visible",
            String::from_utf8_lossy(&c.stdout).trim().lines().count()
        ),
        Ok(c) => println!(
            "  WARNING: kubectl still failing: {}",
            String::from_utf8_lossy(&c.stderr)
                .trim()
                .chars()
                .take(200)
                .collect::<String>()
        ),
        Err(e) => println!("  WARNING: kubectl still failing: {e}"),
    }
    Ok(())
}

/// The fleet, grouped by hypervisor, in site.yml order.
pub struct Fleet {
    pub hosts: Vec<(Host, Vec<Vm>)>,
}

impl Fleet {
    /// Build from site.yml, matching `hosts.py::_build_hosts`.
    pub fn from_config(cfg: &SiteConfig) -> Self {
        let mut hosts: Vec<(Host, Vec<Vm>)> = cfg
            .hypervisors
            .iter()
            .map(|(name, hv)| (Host::from_config(name, hv), Vec::new()))
            .collect();
        for (name, node) in &cfg.nodes {
            if let Some(entry) = hosts.iter_mut().find(|(h, _)| h.name == node.hypervisor) {
                entry.1.push(Vm {
                    name: name.clone(),
                    static_ip: node.ip.clone(),
                    hypervisor: node.hypervisor.clone(),
                    bootstrap: node.bootstrap,
                    memory_mib: node.memory_mib,
                    vcpu: node.vcpu,
                    storage_disk_gb: node.storage_disk_gb,
                });
            }
        }
        Self { hosts }
    }

    pub fn all_vms(&self) -> impl Iterator<Item = (&Host, &Vm)> {
        self.hosts
            .iter()
            .flat_map(|(h, vms)| vms.iter().map(move |v| (h, v)))
    }

    /// The bootstrap VM and the host carrying it.
    ///
    /// site.yml must mark exactly one; the config validator checks that up
    /// front, because discovering it here would mean failing after the ISO has
    /// downloaded.
    pub fn find_bootstrap(&self) -> Result<(&Host, &Vm)> {
        let matches: Vec<(&Host, &Vm)> = self.all_vms().filter(|(_, v)| v.bootstrap).collect();
        if matches.len() != 1 {
            bail!(
                "exactly one VM must have bootstrap: true, found {} — check site.yml",
                matches.len()
            );
        }
        Ok(matches[0])
    }
}

/// Print what a provision WOULD build, and touch nothing.
///
/// Every destructive action in this module is downstream of the same two facts:
/// which VM is the bootstrap, and what the fleet looks like. Printing those is
/// a faithful preview rather than a summary of one.
pub fn plan(cfg: &SiteConfig) -> Result<()> {
    let fleet = Fleet::from_config(cfg);
    // Called for its VALIDATION: it errors if the fleet declares zero or
    // several bootstrap nodes, and a dry run that stayed silent about that
    // would preview a plan that cannot actually be executed.
    let (_bhost, bvm) = fleet.find_bootstrap()?;
    let total: usize = fleet.hosts.iter().map(|(_, v)| v.len()).sum();
    println!("=== DRY RUN — would provision {total} VM(s) ===");
    for (host, vms) in &fleet.hosts {
        println!(
            "  {} ({})",
            host.name,
            host.ssh_target.as_deref().unwrap_or("local")
        );
        for vm in vms {
            let role = if vm.name == bvm.name {
                "BOOTSTRAP"
            } else {
                "joiner"
            };
            let state = if crate::libvirt::vm_exists(host, &crate::libvirt::Vm::new(&vm.name)) {
                "EXISTS, would reconcile"
            } else {
                "would CREATE"
            };
            let disk = match vm.storage_disk_gb {
                Some(g) if g > 0 => format!(", {g}G longhorn"),
                _ => String::new(),
            };
            println!(
                "    {:<8} {:<9} {:<15} {}MiB / {} vCPU{disk}  [{state}]",
                vm.name,
                role,
                vm.static_ip,
                vm.memory_mib.unwrap_or(cfg.defaults.memory_mib),
                vm.vcpu.unwrap_or(cfg.defaults.vcpu),
            );
        }
    }
    println!("\nDRY RUN — nothing was created, started, joined, or written.");
    Ok(())
}

/// Provision the whole fleet: bootstrap first, then every joining node.
///
/// Strictly ordered. The joining nodes need a token minted from the bootstrap
/// node, so parallelising this would only race for something that does not
/// exist yet.
pub fn provision_fleet(cfg: &SiteConfig, ssh_key: &str) -> Result<()> {
    let fleet = Fleet::from_config(cfg);
    let (bootstrap_host, bootstrap_vm) = fleet.find_bootstrap()?;
    let admin = &cfg.admin_user;

    // Phase 1: the bootstrap controller must be fully up BEFORE any other node
    // is created, because their join tokens are generated from it and baked
    // into their seed ISOs. This ordering applies only to the initial build —
    // once formed, every node is an equal controller and the bootstrap node
    // holds no special status.
    println!(
        "=== bootstrap: {} on {} ===",
        bootstrap_vm.name, bootstrap_host.name
    );
    preflight(bootstrap_host)?;
    ensure_disk_pool(bootstrap_host)?;
    ensure_iso_pool(bootstrap_host, cfg)?;
    ensure_kairos_iso(bootstrap_host, cfg)?;
    create_vm(
        bootstrap_host,
        bootstrap_vm,
        cfg,
        None,
        ssh_key,
        admin,
        None,
    )?;

    // The bootstrap VM booting is NOT the same as k0s being ready to mint join
    // tokens. Without this, the first joiner races the control plane's startup.
    println!(
        "[{}] waiting for k0s to be ready on {}...",
        bootstrap_host.name, bootstrap_vm.name
    );
    if !wait_for_k0s_ready(
        admin,
        &bootstrap_vm.static_ip,
        SSH_WAIT_TIMEOUT,
        SSH_WAIT_INTERVAL,
    ) {
        bail!(
            "k0s did not become ready on {} within {SSH_WAIT_TIMEOUT}s",
            bootstrap_vm.name
        );
    }

    // Node names are the VM names (cloud-config sets `hostname: {vm.name}`), so
    // the fleet definition is also the list of nodes the cluster must end up
    // with.
    let expected: Vec<String> = fleet.all_vms().map(|(_, v)| v.name.clone()).collect();
    let all_ips: Vec<String> = fleet.all_vms().map(|(_, v)| v.static_ip.clone()).collect();
    let hosts: Vec<Host> = fleet.hosts.iter().map(|(h, _)| h.clone()).collect();

    let joining: Vec<(&Host, &Vm)> = fleet.all_vms().filter(|(_, v)| !v.bootstrap).collect();
    if joining.is_empty() {
        println!("no joining nodes defined — cluster is a single bootstrap node");
        wait_for_nodes_ready(
            admin,
            &bootstrap_vm.static_ip,
            &expected,
            NODE_READY_TIMEOUT,
            SSH_WAIT_INTERVAL,
        )?;
        enforce_autopilot_pod_security(admin, &bootstrap_vm.static_ip)?;
        return refresh_client_access(admin, &bootstrap_vm.static_ip, &all_ips, &hosts);
    }

    // Phase 2: one token per joining node, minted fresh from the running
    // bootstrap controller.
    println!("=== joining nodes ({}) ===", joining.len());
    for (host, vm) in &joining {
        // Existing VMs get reconciled (autostart, running state) rather than
        // skipped — and crucially we do NOT mint a join token for them, since
        // generating one is pointless work for a node that is already a member.
        if crate::libvirt::vm_exists(host, &crate::libvirt::Vm::new(&vm.name)) {
            reconcile_existing(host, vm, admin);
            continue;
        }
        preflight(host)?;
        ensure_disk_pool(host)?;
        ensure_iso_pool(host, cfg)?;
        ensure_kairos_iso(host, cfg)?;
        let token =
            generate_join_token(admin, bootstrap_host, bootstrap_vm, &cfg.k0s.token_expiry)?;
        create_vm(
            host,
            vm,
            cfg,
            Some(&token),
            ssh_key,
            admin,
            Some((bootstrap_host, &bootstrap_vm.static_ip)),
        )?;
    }

    // Phase 3: do not exit until the cluster actually reflects what was built.
    // create_vm returns when a VM is running, which is ~45-60s before its node
    // registers — so without this, a successful exit does not mean a usable
    // cluster.
    wait_for_nodes_ready(
        admin,
        &bootstrap_vm.static_ip,
        &expected,
        NODE_READY_TIMEOUT,
        SSH_WAIT_INTERVAL,
    )?;

    // Phase 3b: what the cluster cannot declare for itself. k0s owns the
    // k0s-autopilot namespace (ADR-063: Flux must not), and its own manifest
    // stack loses the race to autopilot — see enforce_autopilot_pod_security.
    enforce_autopilot_pod_security(admin, &bootstrap_vm.static_ip)?;

    // Phase 4: leave the OPERATOR'S environment working too. A rebuild that
    // produces a healthy cluster you cannot talk to is not reproducible in any
    // useful sense.
    refresh_client_access(admin, &bootstrap_vm.static_ip, &all_ips, &hosts)
}

#[cfg(test)]
mod tests {
    /// The addresses are positional parameters to `sh -c`, never part of the
    /// script text: an address that looked like shell would still be data.
    #[test]
    fn known_hosts_argv_keeps_addresses_out_of_the_script() {
        let ips = vec!["10.99.0.20".to_string(), "10.99.0.21; rm -rf /".to_string()];
        let argv = super::known_hosts_argv(&ips);
        assert_eq!(&argv[..2], ["sh", "-c"]);
        assert!(
            !argv[2].contains("10.99"),
            "script text must not carry an address: {}",
            argv[2]
        );
        assert!(argv[2].contains("ssh-keygen -R \"$ip\""));
        assert!(argv[2].contains("cat >> ~/.ssh/known_hosts"));
        assert_eq!(argv[3], "known_hosts", "$0 for the -c script");
        assert_eq!(&argv[4..], ips.as_slice());
    }

    use super::*;

    fn vm(name: &str, hv: &str, bootstrap: bool) -> Vm {
        Vm {
            name: name.into(),
            static_ip: "192.0.2.1".into(),
            hypervisor: hv.into(),
            bootstrap,
            memory_mib: None,
            vcpu: None,
            storage_disk_gb: None,
        }
    }

    fn fleet(vms: Vec<Vm>) -> Fleet {
        Fleet {
            hosts: vec![(Host::local("hvA"), vms)],
        }
    }

    #[test]
    fn exactly_one_bootstrap_is_required() {
        let f = fleet(vec![vm("a", "hvA", true), vm("b", "hvA", false)]);
        assert_eq!(f.find_bootstrap().unwrap().1.name, "a");
    }

    #[test]
    fn zero_bootstraps_is_an_error_not_a_default() {
        // Picking "the first node" would build a cluster whose control plane
        // nobody declared, and the mistake would only surface as a fleet that
        // never forms a quorum.
        let f = fleet(vec![vm("a", "hvA", false)]);
        assert!(f.find_bootstrap().is_err());
    }

    #[test]
    fn two_bootstraps_is_an_error() {
        // Two nodes each coming up alone form TWO one-node clusters that can
        // never merge. Failing here costs nothing; failing later costs a wipe.
        let f = fleet(vec![vm("a", "hvA", true), vm("b", "hvA", true)]);
        assert!(f.find_bootstrap().is_err());
    }

    #[test]
    fn a_host_with_no_ssh_target_is_local() {
        let h = Host::local("hvA");
        assert!(h.ssh_target.is_none());
    }

    #[test]
    fn peer_target_falls_back_to_ssh_target() {
        // hosts.py: `peer_target=hv.peer_target or hv.ssh_target`. Dropping the
        // fallback leaves the peer unreachable from the other hypervisor, which
        // only shows up during a cross-host operation.
        let hv = crate::config::HypervisorConfig {
            ssh_target: Some("brad@host".into()),
            peer_target: None,
            disk_pool: "vmpool".into(),
            pool_needs_nocow: false,
            failure_prone: false,
            ssh_public_key: None,
        };
        let h = Host::from_config("hvA", &hv);
        assert_eq!(h.peer_target.as_deref(), Some("brad@host"));
    }

    #[test]
    fn an_explicit_peer_target_is_not_overridden() {
        let hv = crate::config::HypervisorConfig {
            ssh_target: Some("brad@via-controller".into()),
            peer_target: Some("brad@via-peer".into()),
            disk_pool: "vmpool".into(),
            pool_needs_nocow: false,
            failure_prone: false,
            ssh_public_key: None,
        };
        let h = Host::from_config("hvA", &hv);
        assert_eq!(h.peer_target.as_deref(), Some("brad@via-peer"));
    }

    const ADMIN: &str = "\
apiVersion: v1
kind: Config
clusters:
- name: local
  cluster:
    server: https://192.0.2.10:6443
    certificate-authority-data: Q0E=
users:
- name: user
  user:
    client-certificate-data: Q0VSVA==
    client-key-data: S0VZ
contexts:
- name: Default
  context:
    cluster: local
    user: user
current-context: Default
";

    const SCOPED: &str = "\
apiVersion: v1
kind: Config
clusters:
- name: break-glass
  cluster:
    server: https://192.0.2.10:6443
    certificate-authority-data: T0xE
users:
- name: brad
  user:
    client-certificate: /home/brad/.kube/certs/brad.crt
    client-key: /home/brad/.kube/certs/brad.key
- name: break-glass
  user:
    client-certificate-data: T0xE
    client-key-data: T0xE
contexts:
- name: brad
  context:
    cluster: break-glass
    user: brad
- name: break-glass
  context:
    cluster: break-glass
    user: break-glass
current-context: brad
";

    fn names(doc: &crate::yaml::Value, list: &str) -> Vec<String> {
        doc[list]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn merging_admin_credentials_keeps_the_scoped_contexts_and_the_current_one() {
        // bug-165: the roll used to write the admin kubeconfig OVER this file,
        // and posture-check's `--context brad` failed every query next morning.
        let merged = merge_break_glass(SCOPED, ADMIN).unwrap();
        let doc: crate::yaml::Value = crate::yaml::from_str(&merged).unwrap();

        assert_eq!(names(&doc, "contexts"), ["brad", "break-glass"]);
        assert_eq!(names(&doc, "users"), ["brad", "break-glass"]);
        assert_eq!(names(&doc, "clusters"), ["break-glass"]);
        assert_eq!(doc["current-context"].as_str(), Some("brad"));
        // and the break-glass entries are the NEW credentials, not the stale ones
        assert_eq!(
            doc["users"][1]["user"]["client-certificate-data"].as_str(),
            Some("Q0VSVA==")
        );
        assert_eq!(
            doc["clusters"][0]["cluster"]["certificate-authority-data"].as_str(),
            Some("Q0E=")
        );
        // the scoped identity's cert paths are untouched
        assert_eq!(
            doc["users"][0]["user"]["client-certificate"].as_str(),
            Some("/home/brad/.kube/certs/brad.crt")
        );
    }

    #[test]
    fn a_missing_kubeconfig_becomes_break_glass_only() {
        let merged = merge_break_glass("", ADMIN).unwrap();
        let doc: crate::yaml::Value = crate::yaml::from_str(&merged).unwrap();
        assert_eq!(names(&doc, "contexts"), ["break-glass"]);
        assert_eq!(doc["current-context"].as_str(), Some("break-glass"));
        assert_eq!(doc["kind"].as_str(), Some("Config"));
    }

    #[test]
    fn a_current_context_that_no_longer_exists_falls_back_to_break_glass() {
        let orphaned = SCOPED.replace("current-context: brad", "current-context: gone");
        let merged = merge_break_glass(&orphaned, ADMIN).unwrap();
        let doc: crate::yaml::Value = crate::yaml::from_str(&merged).unwrap();
        assert_eq!(doc["current-context"].as_str(), Some("break-glass"));
    }

    #[test]
    fn an_admin_document_without_credentials_is_refused_before_anything_is_written() {
        assert!(merge_break_glass(SCOPED, "apiVersion: v1\nkind: Config\n").is_err());
    }
}
