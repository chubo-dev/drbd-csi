//! The guarded native Attach and Detach continuation of `init-attach`.
//! Lab use only, in one dedicated disposable single-writer QEMU guest.
//! Reached only from `initialize::init_attach` on the same stack, after a
//! successful `drbdmeta` dispatch and readback, under the original context
//! and outer reservation. Never resumed from a file, marker or later run.
//!
//! Sequence for resource `HOST`, minor 100, volume 0: NewResource,
//! NewMinor, Attach (`/dev/csilab/trial`, flex-internal), NewPeer (peer 1,
//! `probepeer1`, protocol C, two primaries off), NewPath (one fixed
//! loopback pair 127.0.0.1:7788 -> 127.0.0.2:7788, never connected),
//! DelPath, DelPeer, Detach, DelMinor, DelResource. The peer must stay
//! StandAlone with unknown role and disk and replication Off; the path must
//! be absent again before DelPeer; no Connect, listener or connection is
//! made. Every phase has a fresh preflight and postcheck: guest boot,
//! persisted intent, binding, plan and attempt, no delete attempt, only the
//! utility files under `/var/lib/drbd`, helper disabled, the 9.3.4 profile
//! and the exact state. Closed-LV evidence under the outer reservation is
//! required before the first send, before Attach (with readback and a
//! capacity recheck), after Detach and at the end. Before NewPeer, NewPath,
//! DelPath, DelPeer and Detach the attached LV must be held only by `drbd100`. Any uncertain reply or
//! unexpected observation stops with no further effect, retry, recovery
//! dispatch or cleanup. Errors carry no frames or dump contents.

#[allow(dead_code)]
#[path = "../drbd_diskless/plan.rs"]
mod plan;

#[path = "../drbd_diskless/live.rs"]
mod live;

#[path = "attach/wire.rs"]
mod wire;

use drbd_csi::genl::{BackingEvidence, DiskState, Drbd934State};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    Admin(plan::Cmd),
    Disk(wire::DiskCmd),
}

const SEQUENCE: [Step; 10] = [
    Step::Admin(plan::Cmd::NewResource),
    Step::Admin(plan::Cmd::NewMinor),
    Step::Disk(wire::DiskCmd::Attach),
    Step::Admin(plan::Cmd::NewPeer),
    Step::Admin(plan::Cmd::NewPath),
    Step::Admin(plan::Cmd::DelPath),
    Step::Admin(plan::Cmd::DelPeer),
    Step::Disk(wire::DiskCmd::Detach),
    Step::Admin(plan::Cmd::DelMinor),
    Step::Admin(plan::Cmd::DelResource),
];

/// `plan::expected` stage for each of our `done` counts.
const PLAN_STAGE: [usize; 11] = [0, 1, 2, 2, 3, 3, 3, 2, 4, 5, 6];

/// Exact state after `done` steps: the diskless shape, including the single
/// StandAlone peer after NewPeer, except that while attached the device is
/// Inconsistent on the trial flex-internal backing, and while the loopback
/// path is configured (done 5) the peer carries the loopback profile
/// instead of the pathless one.
fn expected(done: usize, host: &str) -> Drbd934State {
    let mut s = plan::expected(PLAN_STAGE[done], host);
    if (3..=7).contains(&done) {
        for d in &mut s.devices {
            d.disk = DiskState::Inconsistent;
            d.backing = BackingEvidence::TrialFlexInternal;
        }
    }
    if done == 5 {
        for c in &mut s.connections {
            c.standalone_profile = false;
            c.loopback_profile = true;
        }
    }
    s
}

/// Guest effects and observations. Every method is a fresh observation.
trait Effects {
    fn identity(&mut self, host: &str) -> Result<(), String>;
    fn profile(&mut self) -> Result<(), String>;
    fn state(&mut self) -> Result<Drbd934State, String>;
    fn minor_absent(&mut self) -> Result<(), String>;
    /// Persisted fixture, `/var/lib/drbd` and helper guards.
    fn fixture(&mut self) -> Result<(), String>;
    /// Closed-LV evidence under the outer reservation; `before_attach` adds
    /// the readback and a capacity tick and recheck.
    fn closed(&mut self, before_attach: bool) -> Result<(), String>;
    /// The LV is held only by `drbd100` with the held identity.
    fn attached(&mut self) -> Result<(), String>;
    fn send(&mut self, step: Step, host: &str) -> Result<(), String>;
}

fn observe(g: &mut impl Effects, done: usize, host: &str) -> Result<(), String> {
    g.fixture().map_err(|e| format!("stage {done}: {e}"))?;
    g.identity(host)?;
    g.profile()?;
    if g.state()? != expected(done, host) {
        return Err(format!("unexpected DRBD state at stage {done}"));
    }
    Ok(())
}

fn run_with(g: &mut impl Effects, host: &str) -> Result<(), String> {
    if !plan::valid_host(host) {
        return Err("HOST must be csi followed by 1..16 digits".into());
    }
    g.minor_absent()?;
    for (i, &step) in SEQUENCE.iter().enumerate() {
        observe(g, i, host)?;
        match i {
            0 => g.closed(false)?,
            2 => g.closed(true)?,
            3..=7 => g.attached()?,
            _ => {}
        }
        g.send(step, host)
            .map_err(|e| format!("{step:?} uncertain ({e}); stopped without recovery"))?;
        observe(g, i + 1, host)?;
        if matches!(i + 1, 8 | 10) {
            g.closed(false)?;
        }
    }
    Ok(())
}

pub fn run(live: &mut Live<'_, '_>, host: &str) -> Result<(), String> {
    run_with(live, host)
}

/// Live effects bound to the original `init-attach` context.
pub struct Live<'a, 'r> {
    pub vg: &'a str,
    pub pool: &'a str,
    pub host: &'a str,
    pub boot: &'a str,
    pub uuid: &'a str,
    pub line: &'a str,
    pub request: &'a drbd_csi::lv::Intent<'a>,
    pub bound: &'a drbd_csi::metadata::sizing::CapacityBound,
    pub start: std::time::Instant,
    pub outer: &'a mut drbd_csi::lv::reservation::CreateReservations<
        'r,
        drbd_csi::poll::process::LvsRunner,
        crate::create::Mono,
    >,
    pub size: drbd_csi::lv::sizing::LvSize,
    /// Original (rdev, raw dm/uuid, raw size), held across observations.
    pub held: Option<(u64, Vec<u8>, Vec<u8>)>,
}

fn check_var_lib() -> Result<(), String> {
    let dir = std::fs::read_dir("/var/lib/drbd").map_err(|_| "cannot read /var/lib/drbd")?;
    for e in dir {
        let e = e.map_err(|_| "cannot read /var/lib/drbd")?;
        if !matches!(
            e.file_name().to_str(),
            Some("drbd-minor-100.lkbd" | "node_id")
        ) {
            return Err("unexpected /var/lib/drbd entry".into());
        }
        let m = std::fs::symlink_metadata(e.path()).map_err(|_| "cannot stat /var/lib/drbd")?;
        if !m.file_type().is_file() {
            return Err("irregular /var/lib/drbd entry".into());
        }
    }
    Ok(())
}

/// The outer admission's unbound intent, as admitted by `init_attach`.
fn unbound<'x>(vg: &'x str, pool: &'x str) -> drbd_csi::lv::Intent<'x> {
    let mut unbound = crate::create::fixed_intent(vg, pool);
    unbound.key.boot = drbd_csi_core::BootId(2);
    unbound
}

impl Live<'_, '_> {
    fn evidence(&mut self, rows: &[drbd_csi::lv::ObservedLv<'_>]) -> Result<(), String> {
        use drbd_csi::lv::{self, Decision, Observation, Users};
        let unbound = unbound(self.vg, self.pool);
        let ev = crate::users::collect().map_err(|e| format!("user evidence: {e}"))?;
        let obs = Observation {
            key: unbound.key,
            settled: true,
            vg_uuid: self.vg,
            pool_uuid: self.pool,
            inventory: Some(rows),
            reservation: None,
            users: Users {
                detached: Some(true),
                unmounted: Some(ev.unmounted),
                open: Some(ev.open),
            },
        };
        if !obs.users.clear() {
            return Err("device is in use".into());
        }
        let size = self.size;
        let uuid = self
            .outer
            .check_record(&unbound, &unbound, &obs, &size, crate::create::META_CHARGE)
            .map_err(|e| format!("check_record: {e:?}"))?;
        if uuid != self.uuid {
            return Err("record does not match binding".into());
        }
        if lv::decide(self.request, self.request, &obs) != Decision::Present {
            return Err("binding not present".into());
        }
        lv::mapping::check(self.request, self.request, &obs, &ev.dm_uuid, &ev.size)
            .map_err(|e| format!("mapping evidence: {e:?}"))?;
        let now = (ev.rdev, ev.dm_uuid, ev.size);
        match &self.held {
            None => self.held = Some(now),
            Some(h) if *h == now => {}
            Some(_) => return Err("backing identity changed".into()),
        }
        Ok(())
    }
}

impl Effects for Live<'_, '_> {
    fn identity(&mut self, host: &str) -> Result<(), String> {
        plan::Guest::identity(&mut live::Live, host).map_err(|e| format!("identity: {e}"))
    }

    fn profile(&mut self) -> Result<(), String> {
        plan::Guest::profile(&mut live::Live).map_err(|e| format!("profile: {:?}", e.kind()))
    }

    fn state(&mut self) -> Result<Drbd934State, String> {
        plan::Guest::state(&mut live::Live).map_err(|e| format!("state: {:?}", e.kind()))
    }

    fn minor_absent(&mut self) -> Result<(), String> {
        plan::Guest::minor_absent(&mut live::Live).map_err(|_| "minor 100 present".into())
    }

    fn fixture(&mut self) -> Result<(), String> {
        let boot = crate::create::check_guest(self.vg, self.pool, self.host)?;
        if boot != self.boot {
            return Err("boot changed".into());
        }
        crate::intent::check_persisted(self.host, self.vg, self.pool, &boot)?;
        if crate::create::saved_line(crate::intent::BINDING)? != self.uuid {
            return Err("binding changed".into());
        }
        if crate::intent::read_private(crate::initialize::PLAN)? != self.line {
            return Err("metadata plan mismatch".into());
        }
        if crate::intent::read_private(crate::initialize::ATTEMPT)? != self.line {
            return Err("attempt marker mismatch".into());
        }
        crate::intent::absent(crate::intent::DELETE_ATTEMPT)?;
        check_var_lib()?;
        if crate::initialize::sys_line("/sys/module/drbd/parameters/usermode_helper")? != "disabled"
        {
            return Err("usermode_helper not disabled".into());
        }
        Ok(())
    }

    fn closed(&mut self, before_attach: bool) -> Result<(), String> {
        let id = drbd_csi::lvs::PoolIdentity {
            vg_name: "csilab",
            vg_uuid: self.vg,
            lv_name: "pool",
            lv_uuid: self.pool,
        };
        let mut reader = drbd_csi::poll::inventory::InventoryReader::new(
            id,
            drbd_csi::poll::process::LvsRunner,
            crate::create::Mono(self.start),
            5_000,
        )
        .map_err(|_| "reader")?;
        let rows = reader.read().map_err(|e| format!("read failed: {e:?}"))?;
        if rows.len() != 2
            || !rows.iter().any(|r| r.name == "pool" && r.uuid == self.pool)
            || !rows
                .iter()
                .any(|r| r.name == "trial" && r.uuid == self.uuid)
        {
            return Err("unexpected VG inventory".into());
        }
        self.evidence(&rows)?;
        if before_attach {
            crate::initialize::readback(self.bound)?;
            match self.outer.tick() {
                drbd_csi::poll::monitor::Tick::Idle
                | drbd_csi::poll::monitor::Tick::Polled(Ok(_)) => {}
                t => return Err(format!("tick: {t:?}")),
            }
            self.evidence(&rows)?;
        }
        Ok(())
    }

    fn attached(&mut self) -> Result<(), String> {
        let (rdev, dm_uuid, size) = self.held.as_ref().ok_or("no held identity")?;
        crate::users::attached(*rdev, dm_uuid, size)?;
        // Exercise the same read-only exclusion gates used for deletion.
        // An unrelated read error is not proof that the holder was seen.
        if crate::users::collect().err().as_deref() != Some("device has holders")
            || crate::delete::kernel_detached().err().as_deref()
                != Some("DRBD block device present")
        {
            return Err("attached exclusion checks disagreed".into());
        }
        Ok(())
    }

    fn send(&mut self, step: Step, host: &str) -> Result<(), String> {
        let r = match step {
            Step::Admin(cmd) => plan::Guest::send(&mut live::Live, cmd, host),
            Step::Disk(cmd) => live::exchange_with(
                |family, port| wire::request(cmd, family, port, host),
                |data, sent, family| wire::check_reply(cmd, data, sent, family),
            ),
        };
        r.map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use drbd_csi::genl::{ConnectionState, ReplicationState, ResourceState, Role};

    const HOST: &str = "csi42";

    type Drift = (usize, fn(&mut Drbd934State));

    #[derive(Default)]
    struct Fake {
        done: usize,
        calls: Vec<&'static str>,
        sent: Vec<Step>,
        fail_at: Option<usize>,
        applies: bool,
        minor_present: bool,
        drift: Option<Drift>,
    }

    impl Fake {
        fn hit(&mut self, name: &'static str) -> Result<(), String> {
            self.calls.push(name);
            if self.fail_at == Some(self.calls.len() - 1) {
                return Err("injected".into());
            }
            Ok(())
        }
    }

    impl Effects for Fake {
        fn identity(&mut self, _: &str) -> Result<(), String> {
            self.hit("identity")
        }
        fn profile(&mut self) -> Result<(), String> {
            self.hit("profile")
        }
        fn state(&mut self) -> Result<Drbd934State, String> {
            self.hit("state")?;
            let mut s = expected(self.done, HOST);
            if let Some((stage, m)) = self.drift
                && stage == self.done
            {
                m(&mut s);
            }
            Ok(s)
        }
        fn minor_absent(&mut self) -> Result<(), String> {
            self.hit("absent")?;
            if self.minor_present {
                return Err("present".into());
            }
            Ok(())
        }
        fn fixture(&mut self) -> Result<(), String> {
            self.hit("fixture")
        }
        fn closed(&mut self, before_attach: bool) -> Result<(), String> {
            self.hit(if before_attach {
                "closed+readback"
            } else {
                "closed"
            })
        }
        fn attached(&mut self) -> Result<(), String> {
            self.hit("attached")
        }
        fn send(&mut self, step: Step, _: &str) -> Result<(), String> {
            self.sent.push(step);
            if let Err(e) = self.hit("send") {
                if self.applies {
                    self.done += 1;
                }
                return Err(e);
            }
            self.done += 1;
            Ok(())
        }
    }

    fn count(f: &Fake, name: &str) -> usize {
        f.calls.iter().filter(|c| **c == name).count()
    }

    #[test]
    fn full_sequence_with_observations() {
        let mut f = Fake::default();
        run_with(&mut f, HOST).unwrap();
        assert_eq!(f.sent, SEQUENCE);
        assert_eq!(f.done, 10);
        assert_eq!(count(&f, "absent"), 1);
        assert_eq!(count(&f, "fixture"), 20);
        assert_eq!(count(&f, "state"), 20);
        assert_eq!(count(&f, "closed"), 3);
        assert_eq!(count(&f, "closed+readback"), 1);
        assert_eq!(count(&f, "attached"), 5);
        // The path lives strictly between NewPeer and DelPeer.
        assert_eq!(
            f.sent[3..7],
            [
                Step::Admin(plan::Cmd::NewPeer),
                Step::Admin(plan::Cmd::NewPath),
                Step::Admin(plan::Cmd::DelPath),
                Step::Admin(plan::Cmd::DelPeer),
            ]
        );
        let send = |n: usize| {
            f.calls
                .iter()
                .enumerate()
                .filter(|c| *c.1 == "send")
                .nth(n)
                .unwrap()
                .0
        };
        // Before the first send, Attach, NewPeer, NewPath, DelPath, DelPeer
        // and Detach.
        assert_eq!(f.calls[send(0) - 1], "closed");
        assert_eq!(f.calls[send(2) - 1], "closed+readback");
        for i in 3..=7 {
            assert_eq!(f.calls[send(i) - 1], "attached");
        }
        // After Detach (before DelMinor's preflight) and at the end.
        assert_eq!(f.calls[send(8) - 5], "closed");
        assert_eq!(f.calls[send(8) - 6], "state");
        assert_eq!(*f.calls.last().unwrap(), "closed");
        // Every send is preceded by fixture, identity, profile and state.
        for i in 0..10 {
            let s = send(i);
            let last = f.calls[..s].iter().rposition(|c| *c == "fixture").unwrap();
            assert_eq!(
                &f.calls[last..last + 4],
                ["fixture", "identity", "profile", "state"]
            );
        }
    }

    #[test]
    fn any_failure_stops_with_no_next_call() {
        let total = {
            let mut f = Fake::default();
            run_with(&mut f, HOST).unwrap();
            f.calls.len()
        };
        for k in 0..total {
            for applies in [false, true] {
                let mut f = Fake {
                    fail_at: Some(k),
                    applies,
                    ..Fake::default()
                };
                assert!(run_with(&mut f, HOST).is_err(), "call {k}");
                assert_eq!(f.calls.len(), k + 1, "call {k}");
                assert_eq!(f.sent.len(), count(&f, "send"), "call {k}");
                assert_eq!(f.sent[..], SEQUENCE[..f.sent.len()], "call {k}");
            }
        }
    }

    #[test]
    fn drift_at_any_stage_stops_before_next_effect() {
        let cases: [fn(&mut Drbd934State); 4] = [
            |s| s.resources[0].lab_policy = false,
            |s| s.resources[0].role = Role::Primary,
            |s| {
                s.resources.push(ResourceState {
                    name: "csi7".into(),
                    ..s.resources[0].clone()
                })
            },
            |s| s.resources.clear(),
        ];
        // A peer appearing where none is expected (never applied at stages
        // 4..=6, where a peer is expected).
        let unexpected_peer: [fn(&mut Drbd934State); 2] = [
            |s| s.connections = plan::expected(3, HOST).connections,
            |s| s.peer_devices = plan::expected(3, HOST).peer_devices,
        ];
        let device: [fn(&mut Drbd934State); 4] = [
            |s| s.devices[0].quorum = true,
            |s| s.devices[0].open = true,
            |s| s.devices[0].backing = BackingEvidence::Other,
            |s| s.devices[0].disk = DiskState::UpToDate,
        ];
        let peer: [fn(&mut Drbd934State); 16] = [
            |s| s.connections.clear(),
            |s| s.peer_devices.clear(),
            |s| s.connections.push(s.connections[0].clone()),
            |s| s.peer_devices.push(s.peer_devices[0].clone()),
            |s| s.connections[0].peer_node_id = 2,
            |s| s.peer_devices[0].peer_node_id = 2,
            // Path present before NewPath or still present after DelPath,
            // or missing/different after NewPath.
            |s| s.connections[0].standalone_profile ^= true,
            |s| s.connections[0].loopback_profile ^= true,
            |s| {
                let c = &mut s.connections[0];
                c.standalone_profile = false;
                c.loopback_profile = false;
            },
            |s| s.connections[0].state = ConnectionState::Connecting,
            |s| s.connections[0].peer_role = Some(Role::Secondary),
            |s| s.peer_devices[0].replication = ReplicationState::Established,
            |s| s.peer_devices[0].peer_disk = Some(DiskState::Inconsistent),
            |s| s.peer_devices[0].resync_susp_user = true,
            |s| s.peer_devices[0].resync_susp_dependency = true,
            |s| s.devices[0].disk = DiskState::Diskless,
        ];
        for stage in 1..=9 {
            let mut all: Vec<fn(&mut Drbd934State)> = cases.to_vec();
            if (4..=6).contains(&stage) {
                all.extend(peer);
            } else {
                all.extend(unexpected_peer);
            }
            if (2..=8).contains(&stage) {
                all.extend(device);
            }
            for (i, m) in all.into_iter().enumerate() {
                let mut f = Fake {
                    drift: Some((stage, m)),
                    ..Fake::default()
                };
                assert!(run_with(&mut f, HOST).is_err(), "stage {stage} case {i}");
                assert_eq!(f.done, stage);
                assert_eq!(f.sent.len(), stage);
                assert_eq!(*f.calls.last().unwrap(), "state");
            }
        }
    }

    #[test]
    fn refuses_before_any_effect() {
        let mut f = Fake::default();
        assert!(run_with(&mut f, "node1").is_err());
        assert!(f.calls.is_empty());
        let mut f = Fake {
            minor_present: true,
            ..Fake::default()
        };
        assert!(run_with(&mut f, HOST).is_err());
        assert_eq!(f.calls, ["absent"]);
        let mut f = Fake {
            drift: Some((0, |s| s.resources = plan::expected(1, HOST).resources)),
            ..Fake::default()
        };
        assert!(run_with(&mut f, HOST).is_err());
        assert!(f.sent.is_empty());
    }

    #[test]
    fn expected_states_have_one_standalone_peer_only_while_joined() {
        for done in 0..=10 {
            let s = expected(done, HOST);
            if !(4..=6).contains(&done) {
                assert!(s.connections.is_empty() && s.peer_devices.is_empty());
            }
            assert!(s.devices.iter().all(|d| !d.quorum && !d.open));
            assert!(
                s.resources
                    .iter()
                    .all(|r| r.lab_policy && r.role == Role::Secondary)
            );
        }
        // Independently spelled joined-peer state at stage 4.
        let s = expected(4, HOST);
        assert_eq!(s.connections.len(), 1);
        let c = &s.connections[0];
        assert_eq!(
            (c.resource.as_str(), c.peer_node_id, c.state, c.peer_role),
            (HOST, 1, ConnectionState::StandAlone, None)
        );
        assert!(c.standalone_profile && !c.loopback_profile);
        // Only the path profile differs while the loopback path exists, and
        // the pathless profile is required again before DelPeer.
        let lp = expected(5, HOST);
        let lc = &lp.connections[0];
        assert!(!lc.standalone_profile && lc.loopback_profile);
        let mut back = lp.clone();
        back.connections[0].standalone_profile = true;
        back.connections[0].loopback_profile = false;
        assert_eq!(back, s);
        assert_eq!(expected(6, HOST), s);
        assert_eq!(s.peer_devices.len(), 1);
        let p = &s.peer_devices[0];
        assert_eq!(
            (
                p.peer_node_id,
                p.volume,
                p.minor,
                p.replication,
                p.peer_disk
            ),
            (1, 0, 100, ReplicationState::Off, None)
        );
        assert!(
            !p.resync_susp_user
                && !p.resync_susp_peer
                && !p.resync_susp_dependency
                && !p.resync_susp_max_parallel
                && !p.peer_intentional_diskless
        );
        for done in 3..=7 {
            let s = expected(done, HOST);
            assert_eq!(s.devices.len(), 1);
            assert_eq!(s.devices[0].disk, DiskState::Inconsistent);
            assert_eq!(s.devices[0].backing, BackingEvidence::TrialFlexInternal);
            let mut d = plan::expected(PLAN_STAGE[done], HOST);
            d.devices[0].disk = DiskState::Inconsistent;
            d.devices[0].backing = BackingEvidence::TrialFlexInternal;
            if done == 5 {
                d.connections[0].standalone_profile = false;
                d.connections[0].loopback_profile = true;
            }
            assert_eq!(s, d);
        }
        assert_eq!(expected(3, HOST), expected(7, HOST));
        assert_eq!(expected(4, HOST), expected(6, HOST));
        for (done, stage) in [(0, 0), (1, 1), (2, 2), (8, 2), (9, 5), (10, 6)] {
            assert_eq!(expected(done, HOST), plan::expected(stage, HOST));
        }
        assert_eq!(expected(10, HOST), expected(0, HOST));
    }
}
