//! Who to dial and in which order: the peers file as machines, and the fallback from onion to the direct internet.
//!
//! The peers file holds, per machine, a PeerId, an onion3 address and (in the spec repository's `bootstrap.txt` layout) clearnet
//! multiaddrs, all on one whitespace-separated line; a bare `/onion3/...` line (the older layout) is a machine with an onion only.
//! Order inside one round, machine by machine: the machine's onion address, and when that dial failed and the fallback is on, at once that
//! machine's own direct addresses, tcp first (`/tcp/4001`, then `/tcp/443/tls/ws`); then the next machine. The onions learned from identify
//! come last. Direct addresses come from the file only, never from the wire. IPv4 only (the log redaction knows IPv4, `policy::redact`). QUIC is not dialed.
//! Logs and status carry the machine index and the transport kind only, never an IP, onion or PeerId.
use super::socks::onion_target;
use anyhow::{anyhow, bail, ensure, Result};
use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, PeerId};
use std::time::Duration;

/// How an address is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Onion,
    /// `/ip4/<ip>/tcp/<port>` (the official 4001).
    DirectTcp,
    /// `/ip4/<ip>/tcp/<port>/tls/ws` (the official 443).
    DirectWs,
}

impl Kind {
    pub fn is_direct(self) -> bool {
        self != Kind::Onion
    }
    /// For the log: a transport kind, nothing about the peer.
    pub fn label(self) -> &'static str {
        match self {
            Kind::Onion => "onion",
            Kind::DirectTcp => "direct internet (tcp)",
            Kind::DirectWs => "direct internet (websocket)",
        }
    }
}

/// The transport kind of an address, or `None` when it is not dialable (QUIC, IPv6, dns, anything else).
pub fn classify(a: &Multiaddr) -> Option<Kind> {
    if onion_target(a).is_some() {
        return Some(Kind::Onion);
    }
    let mut parts: Vec<Protocol> = a.iter().collect();
    if matches!(parts.last(), Some(Protocol::P2p(_))) {
        parts.pop();
    }
    match parts.as_slice() {
        [Protocol::Ip4(_), Protocol::Tcp(_)] => Some(Kind::DirectTcp),
        [Protocol::Ip4(_), Protocol::Tcp(_), Protocol::Tls, Protocol::Ws(_)] => Some(Kind::DirectWs),
        _ => None,
    }
}

/// One machine of the peers file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// Position in the file, counted over machines (0-6 for the 7 bootstrap rows). The only name a log line uses.
    pub index: usize,
    pub peer: Option<PeerId>,
    pub onion: Option<Multiaddr>,
    /// Direct addresses in dial order (tcp before websocket, file order inside a kind).
    pub direct: Vec<(Kind, Multiaddr)>,
}

fn with_peer(a: &Multiaddr, peer: Option<&PeerId>) -> Multiaddr {
    let mut a = a.clone();
    if let Some(p) = peer {
        if !matches!(a.iter().last(), Some(Protocol::P2p(_))) {
            a.push(Protocol::P2p(*p));
        }
    }
    a
}

/// Parse the peers file. Errors name the line number, never the content.
pub fn parse_machines(text: &str) -> Result<Vec<Machine>> {
    let mut out: Vec<Machine> = Vec::new();
    for (i, l) in text.lines().enumerate() {
        let l = l.split('#').next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        let (mut peer, mut onion, mut direct) = (None, None::<Multiaddr>, Vec::new());
        for tok in l.split_whitespace() {
            if tok.starts_with('/') {
                let a: Multiaddr = tok.parse().map_err(|_| anyhow!("peers file line {}: not a multiaddr", i + 1))?;
                if let Some(Protocol::P2p(p)) = a.iter().last() {
                    ensure!(peer.is_none_or(|q| q == p), "peers file line {}: two different peer ids", i + 1);
                    peer = Some(p);
                }
                match classify(&a) {
                    Some(Kind::Onion) => {
                        ensure!(onion.is_none(), "peers file line {}: two onion addresses on one line", i + 1);
                        let mut a = a;
                        if matches!(a.iter().last(), Some(Protocol::P2p(_))) {
                            a.pop();
                        }
                        onion = Some(a);
                    }
                    Some(k) => {
                        let mut a = a;
                        if matches!(a.iter().last(), Some(Protocol::P2p(_))) {
                            a.pop();
                        }
                        direct.push((k, a));
                    }
                    // QUIC, IPv6, dns: understood as "not dialed", not an error, so the official bootstrap layout parses as is.
                    None => {
                        ensure!(a.iter().next().is_some_and(|p| matches!(p, Protocol::Ip4(_) | Protocol::Ip6(_) | Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_))), "peers file line {}: only /onion3/<host>:<port> and /ip4/<ip>/tcp/... addresses are used", i + 1);
                    }
                }
            } else if tok.starts_with("12D3KooW") {
                let p: PeerId = tok.parse().map_err(|_| anyhow!("peers file line {}: not a peer id", i + 1))?;
                ensure!(peer.is_none_or(|q| q == p), "peers file line {}: two different peer ids", i + 1);
                peer = Some(p);
            } else {
                bail!("peers file line {}: not a multiaddr or peer id", i + 1);
            }
        }
        ensure!(onion.is_some() || !direct.is_empty(), "peers file line {}: no /onion3/<host>:<port> address (and no /ip4/<ip>/tcp/... one)", i + 1);
        if let Some(o) = &onion {
            // The same machine twice (an older bare onion line plus the full row): keep the first.
            if out.iter().any(|m| m.onion.as_ref() == Some(o)) {
                continue;
            }
        }
        direct.sort_by_key(|(k, _)| *k == Kind::DirectWs); // stable: tcp first, then websocket
        direct.dedup();
        out.push(Machine { index: out.len(), peer, onion, direct });
    }
    ensure!(!out.is_empty(), "the peers file has no address");
    Ok(out)
}

/// One dial the follower makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    /// The machine of the peers file, or `None` for an onion address learned from an identify record.
    pub machine: Option<usize>,
    pub kind: Kind,
    pub addr: Multiaddr,
}

impl Attempt {
    /// "machine 3, onion" / "learned address, onion": safe for any log.
    pub fn describe(&self) -> String {
        match self.machine {
            Some(i) => format!("machine {i}, {}", self.kind.label()),
            None => format!("learned address, {}", self.kind.label()),
        }
    }
}

/// The dials of one round over the list, in order, machine by machine: the onion address, then (when `clearnet` is on) that machine's direct
/// addresses, which the caller reaches only when the onion dial failed (it stops at the first success). The learned onions come last.
/// Interleaving matters: a round of 7 onions with the usual backoff takes about 15 minutes, so a fallback that waited for the whole round
/// would not start for a quarter of an hour.
pub fn round_plan(machines: &[Machine], learned: &[Multiaddr], clearnet: bool) -> Vec<Attempt> {
    let mut v: Vec<Attempt> = Vec::new();
    for m in machines {
        if let Some(o) = &m.onion {
            v.push(Attempt { machine: Some(m.index), kind: Kind::Onion, addr: with_peer(o, m.peer.as_ref()) });
        }
        if clearnet {
            for (k, a) in &m.direct {
                v.push(Attempt { machine: Some(m.index), kind: *k, addr: with_peer(a, m.peer.as_ref()) });
            }
        }
    }
    for a in learned {
        v.push(Attempt { machine: None, kind: Kind::Onion, addr: a.clone() });
    }
    v
}

/// The wait after the `failures`-th failure in a row: 10 s doubling to 300 s (`5 << failures`), plus `extra`.
pub fn backoff(failures: u32, extra: u64) -> Duration {
    Duration::from_secs((5u64 << failures.min(6)).min(300) + extra)
}

/// What the loop needs from the session; the real one is `Session`, the tests use a fake.
#[allow(async_fn_in_trait)]
pub trait Dialer {
    /// `Ok` = a peer session ran and ended well (or by Ctrl-C): the loop stops.
    async fn dial(&mut self, n: u32, a: &Attempt) -> Result<()>;
    /// A dial failed; wait `back` (the real one keeps the executor going meanwhile).
    async fn failed(&mut self, a: &Attempt, e: &anyhow::Error, back: Duration);
    fn stopped(&self) -> bool;
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// This attempt's session ended Ok.
    Done(Attempt),
    /// Every attempt of the plan failed.
    AllFailed,
    Stopped,
    /// `max_dials` reached.
    Limit,
}

/// Walk one plan. `failures` (the backoff exponent) and `dialed` (attempts so far) carry over between rounds. A machine's own addresses
/// (onion, then tcp, then websocket) are doors of one house: no wait between them, and the whole machine counts as one failure; the wait
/// (`backoff`) comes after its last door.
pub async fn drive<D: Dialer>(d: &mut D, plan: &[Attempt], failures: &mut u32, dialed: &mut u32, max_dials: Option<u32>) -> Outcome {
    for (i, a) in plan.iter().enumerate() {
        if d.stopped() {
            return Outcome::Stopped;
        }
        if max_dials.is_some_and(|m| *dialed >= m) {
            return Outcome::Limit;
        }
        *dialed += 1;
        match d.dial(*dialed, a).await {
            Ok(()) => return Outcome::Done(a.clone()),
            Err(e) => {
                let same_house = a.machine.is_some() && plan.get(i + 1).is_some_and(|n| n.kind.is_direct() && n.machine == a.machine);
                let back = if same_house {
                    Duration::ZERO
                } else {
                    *failures += 1;
                    backoff(*failures, 0)
                };
                d.failed(a, &e, back).await;
            }
        }
    }
    Outcome::AllFailed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    fn peer(n: u8) -> PeerId {
        let kp = libp2p::identity::Keypair::ed25519_from_bytes([n; 32]).unwrap();
        kp.public().to_peer_id()
    }
    fn onion(n: u8) -> String {
        format!("/onion3/{}:6529", super::super::socks::base32_lower(&[n; 35]))
    }
    /// A bootstrap-layout line for machine `n`.
    fn row(n: u8) -> String {
        format!("{}\t{}\t/ip4/203.0.113.{n}/tcp/4001 /ip4/203.0.113.{n}/udp/4001/quic-v1 /ip4/203.0.113.{n}/tcp/443/tls/ws /ip4/203.0.113.{n}/udp/443/quic-v1", peer(n), onion(n))
    }
    fn file(k: u8) -> String {
        (1..=k).map(row).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn classify_kinds() {
        let c = |s: &str| classify(&s.parse().unwrap());
        assert_eq!(c(&onion(1)), Some(Kind::Onion));
        assert_eq!(c("/ip4/1.2.3.4/tcp/4001"), Some(Kind::DirectTcp));
        assert_eq!(c("/ip4/1.2.3.4/tcp/443/tls/ws"), Some(Kind::DirectWs));
        assert_eq!(c("/ip4/1.2.3.4/udp/4001/quic-v1"), None);
        assert_eq!(c("/ip6/::1/tcp/4001"), None);
        assert_eq!(c("/dns4/example.org/tcp/4001"), None);
        assert_eq!(c("/ip4/1.2.3.4/tcp/80/ws"), None, "plain ws is not dialed");
    }

    #[test]
    fn bootstrap_rows_parse_into_machines() {
        let m = parse_machines(&file(7)).unwrap();
        assert_eq!(m.len(), 7);
        assert_eq!(m[3].index, 3);
        assert_eq!(m[3].peer, Some(peer(4)));
        assert!(m[3].onion.is_some());
        // two direct addresses kept (tcp then websocket), the two QUIC ones skipped
        assert_eq!(m[3].direct.iter().map(|(k, _)| *k).collect::<Vec<_>>(), [Kind::DirectTcp, Kind::DirectWs]);
    }

    #[test]
    fn old_bare_onion_lines_still_parse_and_dedup() {
        let o = onion(9);
        let m = parse_machines(&format!("# c\n\n{o}\n{o} # again\n")).unwrap();
        assert_eq!(m.len(), 1);
        assert!(m[0].direct.is_empty() && m[0].peer.is_none());
    }

    #[test]
    fn bad_files_are_errors_that_do_not_echo_the_line() {
        assert!(parse_machines("# nothing").is_err());
        assert!(parse_machines("nonsense").is_err());
        assert!(parse_machines("/ip4/1.2.3.4/udp/4001/quic-v1").is_err(), "a line with nothing dialable");
        assert!(parse_machines("/ip4/203.0.113.9/tcp/4001").is_ok(), "a direct-only line is a machine without onion");
        let e = parse_machines("/dns4/example.org/tcp/4001 /unknown/thing").unwrap_err().to_string();
        assert!(!e.contains("example.org"));
        let e = parse_machines(&format!("{} 203.0.113.9", row(1))).unwrap_err().to_string();
        assert!(!e.contains("203.0.113.9"));
    }

    #[test]
    fn plan_is_machine_by_machine_onion_then_direct_tcp_before_websocket() {
        let m = parse_machines(&file(3)).unwrap();
        let p = round_plan(&m, &[], true);
        let order: Vec<(Option<usize>, Kind)> = p.iter().map(|a| (a.machine, a.kind)).collect();
        assert_eq!(
            order,
            [
                (Some(0), Kind::Onion),
                (Some(0), Kind::DirectTcp),
                (Some(0), Kind::DirectWs),
                (Some(1), Kind::Onion),
                (Some(1), Kind::DirectTcp),
                (Some(1), Kind::DirectWs),
                (Some(2), Kind::Onion),
                (Some(2), Kind::DirectTcp),
                (Some(2), Kind::DirectWs),
            ]
        );
        // the peer id is pinned on every dial address
        assert!(p.iter().all(|a| matches!(a.addr.iter().last(), Some(Protocol::P2p(_)))));
    }

    #[test]
    fn learned_onions_follow_the_file_onions_and_never_get_direct_addresses() {
        let m = parse_machines(&file(2)).unwrap();
        let l: Multiaddr = onion(40).parse().unwrap();
        let p = round_plan(&m, &[l], true);
        let last = p.last().unwrap();
        assert_eq!((last.machine, last.kind), (None, Kind::Onion));
        assert_eq!(p.iter().filter(|a| a.machine.is_none()).count(), 1);
        assert!(p.iter().filter(|a| a.kind.is_direct()).all(|a| a.machine.is_some()));
    }

    #[test]
    fn switch_off_means_no_direct_attempt_at_all() {
        let m = parse_machines(&file(7)).unwrap();
        let p = round_plan(&m, &[], false);
        assert_eq!(p.len(), 7);
        assert!(p.iter().all(|a| a.kind == Kind::Onion));
    }

    #[test]
    fn direct_only_machine_is_reached_only_in_the_direct_phase() {
        let m = parse_machines(&format!("{}\n/ip4/203.0.113.77/tcp/4001", row(1))).unwrap();
        let p = round_plan(&m, &[], true);
        assert_eq!(p.iter().filter(|a| a.kind == Kind::Onion).count(), 1);
        assert!(p.iter().any(|a| a.machine == Some(1) && a.kind == Kind::DirectTcp));
    }

    #[test]
    fn describe_has_no_address_in_it() {
        let m = parse_machines(&file(2)).unwrap();
        for a in round_plan(&m, &[], true) {
            let d = a.describe();
            assert!(!d.contains("203.0.113") && !d.contains("onion3") && !d.contains("12D3"), "{d}");
        }
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let s: Vec<u64> = (1..=8).map(|f| backoff(f, 0).as_secs()).collect();
        assert_eq!(s, [10, 20, 40, 80, 160, 300, 300, 300]);
        assert_eq!(backoff(1, 30).as_secs(), 40);
    }

    /// A fake dialer: an address is dialed successfully when its (machine, kind) is in `works`.
    struct Fake {
        works: Vec<(Option<usize>, Kind)>,
        log: Vec<(Option<usize>, Kind)>,
        waits: VecDeque<u64>,
        stop_after: Option<usize>,
    }
    impl Dialer for Fake {
        async fn dial(&mut self, _n: u32, a: &Attempt) -> Result<()> {
            self.log.push((a.machine, a.kind));
            if self.works.contains(&(a.machine, a.kind)) { Ok(()) } else { Err(anyhow!("refused")) }
        }
        async fn failed(&mut self, _a: &Attempt, _e: &anyhow::Error, back: Duration) {
            self.waits.push_back(back.as_secs());
        }
        fn stopped(&self) -> bool {
            self.stop_after.is_some_and(|n| self.log.len() >= n)
        }
    }
    fn fake(works: &[(Option<usize>, Kind)]) -> Fake {
        Fake { works: works.to_vec(), log: vec![], waits: VecDeque::new(), stop_after: None }
    }
    fn run(f: &mut Fake, plan: &[Attempt], max: Option<u32>) -> (Outcome, u32, u32) {
        let (mut fl, mut dl) = (0, 0);
        let o = futures::executor::block_on(drive(f, plan, &mut fl, &mut dl, max));
        (o, fl, dl)
    }

    #[test]
    fn a_working_onion_means_no_direct_dial() {
        let plan = round_plan(&parse_machines(&file(3)).unwrap(), &[], true);
        let mut f = fake(&[(Some(1), Kind::Onion)]);
        let (o, fails, dialed) = run(&mut f, &plan, None);
        assert!(matches!(o, Outcome::Done(a) if a.machine == Some(1) && a.kind == Kind::Onion));
        // machine 0: onion, tcp, ws all failed (one failure for the whole machine), then machine 1's onion worked
        assert_eq!((fails, dialed), (1, 4));
        assert!(f.log.iter().filter(|(m, _)| *m == Some(1)).all(|(_, k)| *k == Kind::Onion), "nothing direct for the machine whose onion worked");
    }

    #[test]
    fn the_first_onion_refusal_tries_that_machines_direct_tcp_at_once() {
        let plan = round_plan(&parse_machines(&file(7)).unwrap(), &[], true);
        let mut f = fake(&[(Some(0), Kind::DirectTcp)]);
        let (o, fails, dialed) = run(&mut f, &plan, None);
        assert!(matches!(o, Outcome::Done(a) if a.machine == Some(0) && a.kind == Kind::DirectTcp));
        assert_eq!((fails, dialed), (0, 2), "the second dial of the whole run is direct, no backoff before it");
        assert_eq!(f.log, [(Some(0), Kind::Onion), (Some(0), Kind::DirectTcp)]);
        assert_eq!(f.waits, [0], "no wait between a machine's onion and its direct address");
    }

    #[test]
    fn all_onions_refused_still_reaches_a_later_machines_direct_tcp_in_one_round() {
        let plan = round_plan(&parse_machines(&file(3)).unwrap(), &[], true);
        let mut f = fake(&[(Some(1), Kind::DirectTcp)]);
        let (o, _, dialed) = run(&mut f, &plan, None);
        assert!(matches!(o, Outcome::Done(a) if a.machine == Some(1) && a.kind == Kind::DirectTcp));
        assert_eq!(dialed, 5);
        assert_eq!(f.log[3..], [(Some(1), Kind::Onion), (Some(1), Kind::DirectTcp)]);
    }

    /// The bug of 0.3.8: 7 onion-only dials with the usual backoff take ~15 minutes, so a fallback after the round never fired in 10.
    #[test]
    fn within_the_first_ten_minutes_of_backoff_a_direct_dial_has_been_made() {
        let plan = round_plan(&parse_machines(&file(7)).unwrap(), &[], true);
        let mut f = fake(&[]);
        let (_, _, _) = run(&mut f, &plan, None);
        // elapsed time before each dial = sum of the waits so far
        let mut t = 0u64;
        let mut first_direct_at = None;
        for (i, (_, k)) in f.log.iter().enumerate() {
            if k.is_direct() && first_direct_at.is_none() {
                first_direct_at = Some(t);
            }
            t += f.waits[i];
        }
        assert_eq!(first_direct_at, Some(0), "direct comes right after the first onion refusal");
    }

    #[test]
    fn a_bare_onion_file_has_nothing_to_dial_directly() {
        let o = onion(1);
        let plan = round_plan(&parse_machines(&format!("{o}\n{}", onion(2))).unwrap(), &[], true);
        assert!(plan.iter().all(|a| a.kind == Kind::Onion));
    }

    #[test]
    fn websocket_is_tried_when_tcp_fails_and_no_wait_between_one_machines_own_addresses() {
        let plan = round_plan(&parse_machines(&file(1)).unwrap(), &[], true);
        let mut f = fake(&[(Some(0), Kind::DirectWs)]);
        let (o, fails, _) = run(&mut f, &plan, None);
        assert!(matches!(o, Outcome::Done(a) if a.kind == Kind::DirectWs));
        assert_eq!(fails, 0);
        // onion failed and tcp is next (no wait), tcp failed and the websocket address of the same machine is next (no wait)
        assert_eq!(f.waits, [0, 0]);
    }

    #[test]
    fn everything_failing_walks_the_whole_plan_with_the_usual_backoff() {
        let plan = round_plan(&parse_machines(&file(2)).unwrap(), &[], true);
        let mut f = fake(&[]);
        let (o, fails, dialed) = run(&mut f, &plan, None);
        assert_eq!(o, Outcome::AllFailed);
        // one failure per machine (onion, tcp, ws), the wait only after a machine's last address
        assert_eq!((fails, dialed), (2, 6));
        assert_eq!(f.waits, [0, 0, 10, 0, 0, 20]);
    }

    #[test]
    fn switch_off_never_dials_direct() {
        let plan = round_plan(&parse_machines(&file(3)).unwrap(), &[], false);
        let mut f = fake(&[(Some(0), Kind::DirectTcp)]);
        let (o, _, _) = run(&mut f, &plan, None);
        assert_eq!(o, Outcome::AllFailed);
        assert!(f.log.iter().all(|(_, k)| *k == Kind::Onion));
    }

    #[test]
    fn max_dials_and_stop_end_the_walk() {
        let plan = round_plan(&parse_machines(&file(3)).unwrap(), &[], true);
        let mut f = fake(&[]);
        let (o, _, dialed) = run(&mut f, &plan, Some(4));
        assert_eq!((o, dialed), (Outcome::Limit, 4));
        let mut f = fake(&[]);
        f.stop_after = Some(2);
        assert_eq!(run(&mut f, &plan, None).0, Outcome::Stopped);
        assert_eq!(f.log.len(), 2);
    }
}
