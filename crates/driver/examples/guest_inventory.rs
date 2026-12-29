//! Lab observer and explicit tagged create for one disposable Linux guest.
//!
//! `guest_inventory VG_UUID POOL_UUID create|delete UUID_OR_DASH` polls the
//! fixed pool `csilab/pool`, reads the complete VG inventory through the
//! fixed `LvsRunner` and prints the `lv::decide` proposal for LV `trial`
//! (128 MiB, token 7, incarnation 42). `-` means unbound. Nothing is applied.
//!
//! The read-only modes run without concurrent effects. The report is
//! settled. The store and reservation are simulated for token 7. Open or
//! non-thin LVs are still rejected because the real inventory omits their
//! pool UUID. A `Present` or `Delete` proposal is printed only after real
//! read-only user and mapping evidence (`guest_inventory/users.rs`) is
//! collected, fed back into `lv::decide` and accepted by
//! `lv::mapping::check`; any evidence error exits nonzero. Other proposals,
//! including `Deleted` after absence, still use simulated clear users.
//!
//! The separate `apply-create VG_UUID POOL_UUID HOSTNAME` and
//! `apply-delete VG_UUID POOL_UUID HOSTNAME CREATE_BOOT LV_UUID` modes
//! (the last two retained by the caller outside the guest) are the only LVM
//! mutations. `recover-binding VG_UUID POOL_UUID HOSTNAME` writes only
//! the private binding record after a reboot. The read-only
//! `monitor-pool VG_UUID POOL_UUID HOSTNAME SAMPLES` mode probes capacity
//! periodically (`guest_inventory/monitor.rs`); the read-only
//! `monitor-active VG_UUID POOL_UUID HOSTNAME SAMPLES` mode does the same
//! with a thin LV active, reading the hidden `csilab-pool-tpool` target.
//! The read-only `monitor-usage VG_UUID POOL_UUID HOSTNAME SAMPLES` mode is
//! `monitor-active` that also vetoes kernel used growth above one lab charge
//! and appends a first/peak/last `usage` summary on full success.
//! The read-only
//! `check-next VG_UUID POOL_UUID HOSTNAME` mode checks after a reboot that
//! the outstanding create plus one more volume fit (`guest_inventory/next.rs`);
//! `monitor-next VG_UUID POOL_UUID HOSTNAME SAMPLES` repeats it periodically.
//! The read-only `check-allocation VG_UUID POOL_UUID HOSTNAME` mode prints
//! `mapped_bytes=N budget_bytes=B` for the bound trial LV under the delete
//! pinning (`guest_inventory/delete.rs`); unlike `apply-delete` it takes no
//! caller-retained history because it never mutates.
//! `apply-create-pair` and `recover-binding-pair`, like the `init-pair-*`
//! modes, take `VG_UUID POOL_UUID HOST LEFT RIGHT` and first install one
//! immutable pair placement (`guest_inventory/placement.rs`): the v3 intent,
//! node 0 for left and 1 for right, and a mandatory create witness.
//! `init-attach` adds a single native attach and detach after successful initialization.
//! `init-metadata` writes DRBD metadata once in the separate
//! [first-use fixture](../../../lab/qemu/metadata.md).
//! See `guest_inventory/create.rs`,
//! `guest_inventory/delete.rs`, `guest_inventory/intent.rs` and
//! `lab/qemu/lifecycle.md`.

#[cfg(target_os = "linux")]
#[path = "guest_inventory/attach.rs"]
mod attach;
#[cfg(all(test, not(target_os = "linux")))]
#[path = "guest_inventory/attach/wire.rs"]
mod attach_wire;
#[cfg(target_os = "linux")]
#[path = "guest_inventory/blank.rs"]
mod blank;
#[cfg(target_os = "linux")]
#[path = "guest_inventory/create.rs"]
mod create;
#[cfg(target_os = "linux")]
#[path = "guest_inventory/delete.rs"]
mod delete;
#[cfg(target_os = "linux")]
#[path = "guest_inventory/initialize.rs"]
mod initialize;
#[cfg(target_os = "linux")]
#[path = "guest_inventory/intent.rs"]
mod intent;
#[cfg(target_os = "linux")]
#[path = "guest_inventory/monitor.rs"]
mod monitor;
#[cfg(target_os = "linux")]
#[path = "guest_inventory/next.rs"]
mod next;
#[cfg(target_os = "linux")]
#[path = "guest_inventory/placement.rs"]
mod placement;
#[cfg(target_os = "linux")]
#[path = "guest_inventory/users.rs"]
mod users;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    // Read-only whole-disk blank check of the fixed /dev/vdb (blank.rs).
    if std::env::args().nth(1).as_deref() == Some("check-blank") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        let result = blank::parse(&args).and_then(|h| blank::check_blank(h).map(|()| h));
        return match result {
            Ok(host) => {
                println!("blank-v1 {host} {}", blank::SIZE);
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("guest_inventory: check-blank refused: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    // Paired modes install their one immutable placement before anything else.
    if let Some(
        mode @ ("apply-create-pair"
        | "recover-binding-pair"
        | "init-pair-hold"
        | "init-pair-connect"
        | "init-pair-agree"
        | "init-pair-stop"
        | "init-pair-path"
        | "audit-pair"
        | "diagnose-pair"
        | "audit-pair-agree"
        | "diagnose-pair-agree"
        | "check-allocation-pair"
        | "monitor-next-pair"
        | "monitor-pending-pair"),
    ) = std::env::args().nth(1).as_deref()
    {
        let all: Vec<String> = std::env::args().skip(2).collect();
        // Opt-in leading `--run RUN` (supported modes only), validated
        // before any I/O and installed with the placement. Absent: legacy.
        let (run, args) = match placement::split_run(mode, &all) {
            Ok(parsed) => parsed,
            Err(e) => {
                eprintln!("guest_inventory: {mode} refused: {e}");
                return std::process::ExitCode::FAILURE;
            }
        };
        // Read-only pending observer for a paired create with no witness at all.
        if mode == "monitor-pending-pair" {
            let [vg, pool, host, left, right, samples] = args else {
                eprintln!(
                    "guest_inventory: usage: {mode} VG_UUID POOL_UUID HOST LEFT RIGHT SAMPLES"
                );
                return std::process::ExitCode::FAILURE;
            };
            if let Err(e) = placement::install_run(host, left, right, run) {
                eprintln!("guest_inventory: {mode} refused: {e}");
                return std::process::ExitCode::FAILURE;
            }
            return match next::monitor_pending_pair(vg, pool, host, samples) {
                Ok(false) => std::process::ExitCode::SUCCESS,
                Ok(true) => {
                    eprintln!("guest_inventory: {mode} observed capacity pressure");
                    std::process::ExitCode::FAILURE
                }
                Err(e) => {
                    eprintln!("guest_inventory: {mode} failed: {e}");
                    std::process::ExitCode::FAILURE
                }
            };
        }
        // The agree audits take LV_UUID INIT_BOOT EXPECTED_PLAN; the last is
        // the external agreement line without LF. Never inferred from markers.
        if matches!(
            mode,
            "audit-pair-agree" | "diagnose-pair-agree" | "check-allocation-pair"
        ) {
            let [vg, pool, host, left, right, lv, init_boot, plan] = args else {
                eprintln!(
                    "guest_inventory: usage: {mode} VG_UUID POOL_UUID HOST LEFT RIGHT LV_UUID INIT_BOOT EXPECTED_PLAN"
                );
                return std::process::ExitCode::FAILURE;
            };
            // Mandatory validated run, refused before any IO.
            if mode == "check-allocation-pair" && run.is_none() {
                eprintln!("guest_inventory: {mode} refused: --run RUN is required");
                return std::process::ExitCode::FAILURE;
            }
            if let Err(e) = placement::install_run(host, left, right, run) {
                eprintln!("guest_inventory: {mode} refused: {e}");
                return std::process::ExitCode::FAILURE;
            }
            let run = match mode {
                "diagnose-pair-agree" => initialize::diagnose_pair_agree,
                "check-allocation-pair" => initialize::check_allocation_pair,
                _ => initialize::audit_pair_agree,
            };
            return match run(vg, pool, host, left, right, lv, init_boot, plan) {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("guest_inventory: {mode} refused: {e}");
                    std::process::ExitCode::FAILURE
                }
            };
        }
        // `audit-pair`, `diagnose-pair` and `monitor-next-pair` take two
        // extra independent values.
        let (base, extra) = if matches!(mode, "audit-pair" | "diagnose-pair" | "monitor-next-pair")
        {
            if args.len() != 7 {
                let tail = if mode == "monitor-next-pair" {
                    "LV_UUID SAMPLES"
                } else {
                    "LV_UUID INIT_BOOT"
                };
                eprintln!(
                    "guest_inventory: usage: {mode} VG_UUID POOL_UUID HOST LEFT RIGHT {tail}"
                );
                return std::process::ExitCode::FAILURE;
            }
            args.split_at(5)
        } else {
            (args, &[][..])
        };
        let [vg, pool, host, left, right] = base else {
            eprintln!("guest_inventory: usage: {mode} VG_UUID POOL_UUID HOST LEFT RIGHT");
            return std::process::ExitCode::FAILURE;
        };
        if let Err(e) = placement::install_run(host, left, right, run) {
            eprintln!("guest_inventory: {mode} refused: {e}");
            return std::process::ExitCode::FAILURE;
        }
        if let ("monitor-next-pair", [lv, samples]) = (mode, extra) {
            return match next::monitor_next_pair(vg, pool, host, lv, samples) {
                Ok(false) => std::process::ExitCode::SUCCESS,
                Ok(true) => {
                    eprintln!("guest_inventory: monitor-next-pair observed capacity pressure");
                    std::process::ExitCode::FAILURE
                }
                Err(e) => {
                    eprintln!("guest_inventory: monitor-next-pair failed: {e}");
                    std::process::ExitCode::FAILURE
                }
            };
        }
        if let [lv, init_boot] = extra {
            let run = if mode == "diagnose-pair" {
                initialize::diagnose_pair
            } else {
                initialize::audit_pair
            };
            return match run(vg, pool, host, left, right, lv, init_boot) {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("guest_inventory: {mode} refused: {e}");
                    std::process::ExitCode::FAILURE
                }
            };
        }
        let pair_result = match mode {
            "init-pair-stop" => Some(
                initialize::init_pair_stop(vg, pool, host, left, right)
                    .map(|_| "PairStopped".to_owned()),
            ),
            "init-pair-agree" => Some(
                initialize::init_pair_agree(vg, pool, host, left, right)
                    .map(|_| "PairAgreedConnectedThenDisconnected".to_owned()),
            ),
            "apply-create-pair" => {
                Some(create::apply_create(vg, pool, host).map(|()| "Created".to_owned()))
            }
            "recover-binding-pair" => {
                Some(intent::recover(vg, pool, host).map(|u| format!("Recovered {u}")))
            }
            _ => None,
        };
        if let Some(r) = pair_result {
            return match r {
                Ok(s) => {
                    println!("{s}");
                    std::process::ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("guest_inventory: {mode} refused: {e}");
                    std::process::ExitCode::FAILURE
                }
            };
        }
    }
    if std::env::args().nth(1).as_deref() == Some("init-pair-hold") {
        let args: Vec<_> = std::env::args().skip(2).collect();
        let [vg, pool, host, left, right] = args.as_slice() else {
            eprintln!("guest_inventory: usage: init-pair-hold VG_UUID POOL_UUID HOST LEFT RIGHT");
            return std::process::ExitCode::FAILURE;
        };
        return match initialize::init_pair_hold(vg, pool, host, left, right) {
            Ok(_) => {
                println!("PairHoldReleased");
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("guest_inventory: init-pair-hold refused: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if std::env::args().nth(1).as_deref() == Some("init-pair-connect") {
        let args: Vec<_> = std::env::args().skip(2).collect();
        let [vg, pool, host, left, right] = args.as_slice() else {
            eprintln!(
                "guest_inventory: usage: init-pair-connect VG_UUID POOL_UUID HOST LEFT RIGHT"
            );
            return std::process::ExitCode::FAILURE;
        };
        return match initialize::init_pair_connect(vg, pool, host, left, right) {
            Ok(_) => {
                println!("PairConnectedThenDisconnected");
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("guest_inventory: init-pair-connect refused: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if std::env::args().nth(1).as_deref() == Some("init-pair-path") {
        let args: Vec<_> = std::env::args().skip(2).collect();
        let [vg, pool, host, left, right] = args.as_slice() else {
            eprintln!("guest_inventory: usage: init-pair-path VG_UUID POOL_UUID HOST LEFT RIGHT");
            return std::process::ExitCode::FAILURE;
        };
        return match initialize::init_pair(vg, pool, host, left, right) {
            Ok(_) => {
                println!("PairPathDetached");
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("guest_inventory: init-pair-path refused: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if let Some(mode @ ("init-metadata" | "init-attach")) = std::env::args().nth(1).as_deref() {
        let args: Vec<String> = std::env::args().skip(2).collect();
        // CREATE_BOOT and LV_UUID come from the supervising caller's own
        // record kept outside the guest, never from the restored guest.
        let [vg, pool, host, create_boot, lv] = args.as_slice() else {
            eprintln!(
                "guest_inventory: usage: {mode} VG_UUID POOL_UUID HOSTNAME CREATE_BOOT LV_UUID"
            );
            return std::process::ExitCode::FAILURE;
        };
        let expected = initialize::Expected { create_boot, lv };
        let trial = mode == "init-attach";
        let result = if trial {
            initialize::init_attach(vg, pool, host, &expected)
        } else {
            initialize::init_metadata(vg, pool, host, &expected)
        };
        return match result {
            Ok(_) => {
                println!(
                    "{}",
                    if trial {
                        "AttachedThenDetached"
                    } else {
                        "FreshStructure"
                    }
                );
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("guest_inventory: {mode} refused: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if std::env::args().nth(1).as_deref() == Some("monitor-usage") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        let [vg, pool, host, samples] = args.as_slice() else {
            eprintln!("guest_inventory: usage: monitor-usage VG_UUID POOL_UUID HOSTNAME SAMPLES");
            return std::process::ExitCode::FAILURE;
        };
        return match monitor::monitor_usage(vg, pool, host, samples) {
            Ok(false) => std::process::ExitCode::SUCCESS,
            Ok(true) => {
                eprintln!("guest_inventory: monitor-usage observed capacity pressure");
                std::process::ExitCode::FAILURE
            }
            Err(e) => {
                eprintln!("guest_inventory: monitor-usage failed: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if std::env::args().nth(1).as_deref() == Some("monitor-transfer") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        let [vg, pool, host, samples] = args.as_slice() else {
            eprintln!(
                "guest_inventory: usage: monitor-transfer VG_UUID POOL_UUID HOSTNAME SAMPLES"
            );
            return std::process::ExitCode::FAILURE;
        };
        return match monitor::monitor_transfer(vg, pool, host, samples) {
            Ok(false) => std::process::ExitCode::SUCCESS,
            Ok(true) => {
                eprintln!("guest_inventory: monitor-transfer observed capacity pressure");
                std::process::ExitCode::FAILURE
            }
            Err(e) => {
                eprintln!("guest_inventory: monitor-transfer failed: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if std::env::args().nth(1).as_deref() == Some("monitor-copy") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        let [vg, pool, host, samples] = args.as_slice() else {
            eprintln!("guest_inventory: usage: monitor-copy VG_UUID POOL_UUID HOSTNAME SAMPLES");
            return std::process::ExitCode::FAILURE;
        };
        return match monitor::monitor_copy(vg, pool, host, samples) {
            Ok(false) => std::process::ExitCode::SUCCESS,
            Ok(true) => {
                eprintln!("guest_inventory: monitor-copy observed capacity pressure");
                std::process::ExitCode::FAILURE
            }
            Err(e) => {
                eprintln!("guest_inventory: monitor-copy failed: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if std::env::args().nth(1).as_deref() == Some("monitor-active") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        let [vg, pool, host, samples] = args.as_slice() else {
            eprintln!("guest_inventory: usage: monitor-active VG_UUID POOL_UUID HOSTNAME SAMPLES");
            return std::process::ExitCode::FAILURE;
        };
        return match monitor::monitor_active(vg, pool, host, samples) {
            Ok(false) => std::process::ExitCode::SUCCESS,
            Ok(true) => {
                eprintln!("guest_inventory: monitor-active observed capacity pressure");
                std::process::ExitCode::FAILURE
            }
            Err(e) => {
                eprintln!("guest_inventory: monitor-active failed: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    let inspect_mode = match std::env::args().nth(1).as_deref() {
        Some("inspect-pressure") => Some(("inspect-pressure", monitor::Mode::Inactive)),
        Some("inspect-pressure-active") => Some(("inspect-pressure-active", monitor::Mode::Active)),
        _ => None,
    };
    if let Some((cmd, mode)) = inspect_mode {
        let args: Vec<String> = std::env::args().skip(2).collect();
        let [vg, pool, host] = args.as_slice() else {
            eprintln!("guest_inventory: usage: {cmd} VG_UUID POOL_UUID HOSTNAME");
            return std::process::ExitCode::FAILURE;
        };
        return match monitor::inspect_pressure(mode, vg, pool, host) {
            Ok(false) => std::process::ExitCode::SUCCESS,
            Ok(true) => {
                eprintln!("guest_inventory: {cmd} observed kernel pool pressure");
                std::process::ExitCode::FAILURE
            }
            Err(e) => {
                eprintln!("guest_inventory: {cmd}: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if std::env::args().nth(1).as_deref() == Some("inspect-read-only-full") {
        // Diagnostic only: always exits failure, printing the one refusal
        // line only when strict `ro` with zero reported free metadata was
        // confirmed inside the guest/boot bracket.
        let args: Vec<String> = std::env::args().skip(2).collect();
        let [vg, pool, host] = args.as_slice() else {
            eprintln!("guest_inventory: usage: inspect-read-only-full VG_UUID POOL_UUID HOSTNAME");
            return std::process::ExitCode::FAILURE;
        };
        match monitor::inspect_read_only_full(vg, pool, host) {
            Ok(true) => {}
            Ok(false) => eprintln!("guest_inventory: inspect-read-only-full: not confirmed"),
            Err(e) => eprintln!("guest_inventory: inspect-read-only-full: {e}"),
        }
        return std::process::ExitCode::FAILURE;
    }
    if std::env::args().nth(1).as_deref() == Some("monitor-pool") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        let [vg, pool, host, samples] = args.as_slice() else {
            eprintln!("guest_inventory: usage: monitor-pool VG_UUID POOL_UUID HOSTNAME SAMPLES");
            return std::process::ExitCode::FAILURE;
        };
        return match monitor::monitor_pool(vg, pool, host, samples) {
            Ok(false) => std::process::ExitCode::SUCCESS,
            Ok(true) => {
                eprintln!("guest_inventory: monitor-pool observed capacity pressure");
                std::process::ExitCode::FAILURE
            }
            Err(e) => {
                eprintln!("guest_inventory: monitor-pool failed: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if std::env::args().nth(1).as_deref() == Some("monitor-next") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        let [vg, pool, host, samples] = args.as_slice() else {
            eprintln!("guest_inventory: usage: monitor-next VG_UUID POOL_UUID HOSTNAME SAMPLES");
            return std::process::ExitCode::FAILURE;
        };
        return match next::monitor_next(vg, pool, host, samples) {
            Ok(false) => std::process::ExitCode::SUCCESS,
            Ok(true) => {
                eprintln!("guest_inventory: monitor-next observed capacity pressure");
                std::process::ExitCode::FAILURE
            }
            Err(e) => {
                eprintln!("guest_inventory: monitor-next failed: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if std::env::args().nth(1).as_deref() == Some("check-next") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        let [vg, pool, host] = args.as_slice() else {
            eprintln!("guest_inventory: usage: check-next VG_UUID POOL_UUID HOSTNAME");
            return std::process::ExitCode::FAILURE;
        };
        return match next::check_next(vg, pool, host) {
            Ok(()) => {
                println!("NextAdmissible");
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("guest_inventory: check-next refused: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if std::env::args().nth(1).as_deref() == Some("apply-create") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        let [vg, pool, host] = args.as_slice() else {
            eprintln!("guest_inventory: usage: apply-create VG_UUID POOL_UUID HOSTNAME");
            return std::process::ExitCode::FAILURE;
        };
        return match create::apply_create(vg, pool, host) {
            Ok(()) => {
                println!("Created");
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("guest_inventory: apply-create refused: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if std::env::args().nth(1).as_deref() == Some("apply-delete") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        // CREATE_BOOT and LV_UUID come from the supervising caller's own
        // record kept outside the guest, never from the restored guest.
        let [vg, pool, host, create_boot, lv] = args.as_slice() else {
            eprintln!(
                "guest_inventory: usage: apply-delete VG_UUID POOL_UUID HOSTNAME CREATE_BOOT LV_UUID"
            );
            return std::process::ExitCode::FAILURE;
        };
        let expected = initialize::Expected { create_boot, lv };
        return match delete::apply_delete(vg, pool, host, expected) {
            Ok(()) => {
                println!("Deleted");
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("guest_inventory: apply-delete refused: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if std::env::args().nth(1).as_deref() == Some("check-allocation") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        let [vg, pool, host] = args.as_slice() else {
            eprintln!("guest_inventory: usage: check-allocation VG_UUID POOL_UUID HOSTNAME");
            return std::process::ExitCode::FAILURE;
        };
        return match delete::check_allocation(vg, pool, host) {
            Ok((mapped, budget)) => {
                println!("mapped_bytes={mapped} budget_bytes={budget}");
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("guest_inventory: check-allocation refused: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if std::env::args().nth(1).as_deref() == Some("recover-binding") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        let [vg, pool, host] = args.as_slice() else {
            eprintln!("guest_inventory: usage: recover-binding VG_UUID POOL_UUID HOSTNAME");
            return std::process::ExitCode::FAILURE;
        };
        return match intent::recover(vg, pool, host) {
            Ok(uuid) => {
                println!("Recovered {uuid}");
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("guest_inventory: recover-binding refused: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    observe()
}

#[cfg(target_os = "linux")]
fn observe() -> std::process::ExitCode {
    use drbd_csi::lv::{
        self, Binding, Decision, Intent, Observation, Op, OpToken, ReplicaKey, Users,
    };
    use drbd_csi::lvs::PoolIdentity;
    use drbd_csi::poll::inventory::InventoryReader;
    use drbd_csi::poll::process::LvsRunner;
    use drbd_csi::poll::{Clock, PoolPoller};
    use drbd_csi::pool::Millis;
    use drbd_csi_core::{BootId, Generation, Incarnation, NodeId, VolumeId};
    use std::process::ExitCode;
    use std::time::Instant;

    struct Mono(Instant);
    impl Clock for Mono {
        fn now(&mut self) -> Millis {
            Millis::try_from(self.0.elapsed().as_millis()).unwrap_or(Millis::MAX)
        }
    }
    let fail = |what: &str| {
        eprintln!("guest_inventory: {what}");
        ExitCode::FAILURE
    };

    let args: Vec<String> = std::env::args().skip(1).collect();
    let [vg_uuid, pool_uuid, op, bound] = args.as_slice() else {
        return fail("usage: guest_inventory VG_UUID POOL_UUID create|delete UUID_OR_DASH");
    };
    let op = match op.as_str() {
        "create" => Op::Create,
        "delete" => Op::Delete,
        _ => return fail("invalid operation"),
    };
    let binding = match bound.as_str() {
        "-" => Binding::Unbound,
        u => Binding::Bound(u),
    };
    let id = PoolIdentity {
        vg_name: "csilab",
        vg_uuid,
        lv_name: "pool",
        lv_uuid: pool_uuid,
    };
    if id.validate().is_err() {
        return fail("invalid identity");
    }
    let start = Instant::now();
    let Ok(mut poller) = PoolPoller::new(id, LvsRunner, Mono(start), 5_000) else {
        return fail("invalid identity");
    };
    if let Err(e) = poller.poll() {
        return fail(&format!("poll failed: {e:?}"));
    }
    let Ok(mut reader) = InventoryReader::new(id, LvsRunner, Mono(start), 5_000) else {
        return fail("invalid identity");
    };
    let rows = match reader.read() {
        Ok(rows) => rows,
        Err(e) => return fail(&format!("read failed: {e:?}")),
    };

    let key = ReplicaKey {
        volume: VolumeId::new(1).unwrap(),
        incarnation: Incarnation(42),
        node: NodeId::new(1).unwrap(),
        generation: Generation::FIRST,
        boot: BootId(1),
    };
    let intent = Intent {
        op,
        key,
        vg_uuid,
        pool_uuid,
        name: "trial",
        size: 128 << 20,
        token: OpToken(7),
        binding,
    };
    // Successful poll and read both verified the exact pool identity.
    let obs = Observation {
        key,
        settled: true,
        vg_uuid,
        pool_uuid,
        inventory: Some(&rows),
        reservation: Some(OpToken(7)),
        users: Users {
            detached: Some(true),
            unmounted: Some(true),
            open: Some(0),
        },
    };
    let show = |d: Decision<'_>| match d {
        Decision::Create => println!("Create"),
        Decision::Record(u) => println!("Record {u}"),
        Decision::Present => println!("Present"),
        Decision::Delete(u) => println!("Delete {u}"),
        Decision::Deleted => println!("Deleted"),
        Decision::Refuse(r) => println!("Refuse {r:?}"),
    };
    let simulated = lv::decide(&intent, &intent, &obs);
    if !matches!(simulated, Decision::Present | Decision::Delete(_)) {
        show(simulated);
        return ExitCode::SUCCESS;
    }
    // Present and Delete never rest on simulated user facts. Only `detached`
    // (no DRBD in this fixture) remains an assumption.
    let ev = match users::collect() {
        Ok(ev) => ev,
        Err(e) => return fail(&format!("user evidence: {e}")),
    };
    let real = Observation {
        users: Users {
            detached: Some(true),
            unmounted: Some(ev.unmounted),
            open: Some(ev.open),
        },
        ..obs
    };
    // A bound Create can be Present even with users. The fixture requires
    // exclusion for both operations before the shell proceeds.
    if !real.users.clear() {
        return fail("device is in use");
    }
    let decision = lv::decide(&intent, &intent, &real);
    if let Err(e) = lv::mapping::check(&intent, &intent, &real, &ev.dm_uuid, &ev.size) {
        return fail(&format!("mapping evidence: {e:?}"));
    }
    show(decision);
    ExitCode::SUCCESS
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("guest_inventory: Linux only");
    std::process::ExitCode::FAILURE
}
