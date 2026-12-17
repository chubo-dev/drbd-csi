//! CI runner and exact-seed replay. Only this test reads its environment.

use std::{env, time::Instant};

fn parameter(key: &str, default: u64) -> u64 {
    match env::var(key) {
        Ok(value) => value.parse().unwrap_or_else(|_| panic!("invalid {key}")),
        Err(env::VarError::NotPresent) => default,
        Err(err) => panic!("{key} {err}"),
    }
}

#[test]
#[ignore = "explicit seed range in CI or local replay"]
fn histories() {
    let first = parameter("DRBD_FIRST_SEED", 0);
    let count = parameter("DRBD_SEEDS", 1);
    assert!((1..=1_000_000).contains(&count));
    let last = first.checked_add(count - 1).expect("seed overflow");
    let start = Instant::now();
    for seed in first..=last {
        reservations(seed);
        if let Err(failure) = drbd_csi_sim::run(seed) {
            panic!("DRBD_FIRST_SEED={seed} DRBD_SEEDS=1 {failure:?}");
        }
    }
    eprintln!("Seeds {first}..={last} passed in {:?}", start.elapsed());
}

// Two requests race for two minor/port pairs. Deliver duplicated stale
// effects after both controllers have moved on. Check actual ownership on
// every step, not just distinct values in the final responses.
fn reservations(seed: u64) {
    use drbd_csi_store::allocator::*;
    let mut m = Model::default();
    for i in 1..=3u128 {
        let name = format!("n{i}");
        let record = Record::Node(Node {
            op: i,
            incarnation: i,
            name: name.clone(),
            state: NodeState::Active,
            node_uid: i,
            failure_domain: name.clone(),
            zone: "z".into(),
            free_bytes: 4096,
        });
        m.apply(&Effect {
            key: Key::Node(name),
            record,
            expected: None,
        })
        .unwrap();
    }
    let cfg = Config {
        range: 2,
        ..Config::default()
    };
    let mut controllers = [Controller::new(cfg.clone(), 1), Controller::new(cfg, 2)];
    let requests = [Layout::TwoPlusWitness, Layout::ThreeReplicas].map(|layout| Request {
        name: if layout == Layout::TwoPlusWitness {
            "a"
        } else {
            "b"
        }
        .into(),
        size_bytes: 1024,
        layout,
        zones: Vec::new(),
    });
    let mut delayed = Vec::new();
    let mut state = seed;
    let mut ready = 0;
    for step in 0..48 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let mut writes = Vec::new();
        for (c, r) in controllers.iter_mut().zip(&requests) {
            if let Plan::Write(e) = c.provision(&m, r, step) {
                writes.push(e);
            }
        }
        if state >> 63 != 0 {
            writes.reverse();
        }
        if step < 24
            && (state >> 60) & 1 == 1
            && let Some(e) = writes.pop()
        {
            if (state >> 59) & 1 == 1 {
                writes.push(e.clone());
            }
            delayed.push(e);
        }
        if (state >> 61) & 1 == 1 || step >= 24 {
            writes.append(&mut delayed);
        }
        for e in writes {
            let _ = m.apply(&e);
            // Older attempts can temporarily retain a hold until a
            // conditional sweep. A current attempt must match its pair.
            for k in [SlotKind::Minor, SlotKind::Port] {
                for (value, slot, _) in m.slots(k) {
                    let Some(h) = &slot.hold else { continue };
                    let Some((v, _)) = m.volume(&h.volume) else {
                        panic!("unknown holder {h:?} seed {seed} step {step}")
                    };
                    assert_eq!(v.incarnation, h.incarnation, "seed {seed} step {step}");
                    assert!(
                        h.attempt <= v.attempt,
                        "future hold {h:?} seed {seed} step {step}"
                    );
                    if h.attempt == v.attempt {
                        assert_eq!(
                            v.pair.map(|p| p.get(k)),
                            Some(value),
                            "seed {seed} step {step} {h:?}"
                        );
                    } else {
                        assert!(
                            matches!(controllers[0].sweep(&m, k, value), Plan::Write(_)),
                            "unrecoverable hold {h:?} seed {seed} step {step}"
                        );
                    }
                }
            }
            ready = 0;
            for r in &requests {
                let Some((v, _)) = m.volume(&r.name) else {
                    continue;
                };
                if v.state != VolumeState::Ready {
                    continue;
                }
                ready += 1;
                for k in [SlotKind::Minor, SlotKind::Port] {
                    let slot = m.slot(k, v.pair.unwrap().get(k)).unwrap().0;
                    let want = Hold {
                        volume: v.name.clone(),
                        incarnation: v.incarnation,
                        attempt: v.attempt,
                    };
                    assert_eq!(
                        slot.hold.as_ref(),
                        Some(&want),
                        "seed {seed} step {step} {e:?}"
                    );
                }
            }
        }
    }
    assert_eq!(ready, 2, "reservation progress seed {seed}");
}
