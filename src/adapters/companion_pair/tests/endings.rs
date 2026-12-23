//! How the mode ends: its limits, signals, and what is still being answered.
use super::connection::Shared;
use super::*;
use crate::access::pairing::test_joiner::parse;
use crate::access::pairing::wire::PairMessage;
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;
use std::time::Instant;

/// A mode without its beginning: a joiner has already opened its session.
struct Opened {
    provider: Provider,
    shared: Shared,
    listener: TcpListener,
    joiner: TestJoiner,
    code: String,
}

fn opened() -> Opened {
    let provider = provider();
    let tls = ServerIdentity::load(&provider.state, "127.0.0.1").unwrap();
    let made = || {
        let secret = Zeroizing::new([3; 32]);
        Invitation::new([1; 32], [2; 16], secret, u64::MAX, "127.0.0.1:1".into())
    };
    let mut session = PairingSession::new(
        parse(&made().encode()),
        "Mac".into(),
        LIMITS.serving,
        |_| true,
    );
    let mut joiner = TestJoiner::new(&made().encode(), P256Request::new().der(), [5; 32]);
    let mut send = |message: Value| {
        let message: PairMessage = serde_json::from_value(message).unwrap();
        let reply = session.handle(&message, Duration::ZERO, [9; 32]).unwrap();
        serde_json::to_value(reply).unwrap()
    };
    let code = joiner.joined(&send(joiner.join()));
    send(joiner.status());
    assert!(session.code_expected());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    Opened {
        provider,
        shared: Shared::new(tls.tls, session, LIMITS.handshake),
        listener,
        joiner,
        code,
    }
}

impl Opened {
    fn enroll(&self) {
        let mut session = self.shared.session();
        assert!(matches!(
            session.type_code(&self.code, Duration::ZERO),
            Typed::Matched { .. }
        ));
        session.enrolled(Issued {
            certificate: vec![1],
            client_ca: vec![2],
            server_ca: vec![3],
        });
    }
}

/// Runs `then` in such a mode; the names of its events and the result.
fn in_mode<T>(
    opened: Opened,
    limits: Limits,
    input: &Receiver<ConsoleInput>,
    signals: usize,
    then: impl FnOnce(&mut Mode<'_>) -> T,
) -> (T, Vec<String>) {
    let mut events = Vec::new();
    let signals = AtomicUsize::new(signals);
    let result = then(&mut Mode {
        limits,
        listener: opened.listener,
        shared: opened.shared,
        expires_at_unix_seconds: u64::MAX,
        input,
        signals: &signals,
        emit: &mut |event| {
            let event: Value = serde_json::from_slice(&event.line()).unwrap();
            events.push(event["event"].as_str().unwrap().to_owned());
            true
        },
    });
    (result, events)
}

#[test]
fn a_code_typed_before_the_question_is_never_compared() {
    let opened = opened();
    let (keys, input) = sync_channel(console::MAX_WAITING_LINES);
    let line = Zeroizing::new(opened.code.clone());
    keys.send(ConsoleInput::Line(line)).unwrap();
    keys.send(ConsoleInput::Closed).unwrap();
    let (end, events) = in_mode(opened, LIMITS, &input, 0, |mode| mode.await_code());
    assert_eq!(end, Err(EndReason::Cancelled));
    assert_eq!(events, ["code_not_expected"]);
}

/// The signal comes after the loop looked for one, together with the code.
#[test]
fn a_signal_just_before_issuing_still_cancels() {
    static SIGNALS: AtomicUsize = AtomicUsize::new(0);
    static ROUNDS: AtomicUsize = AtomicUsize::new(0);
    static CODE: Mutex<Option<(SyncSender<ConsoleInput>, String)>> = Mutex::new(None);
    let opened = opened();
    let (keys, input) = sync_channel(1);
    *CODE.lock().unwrap() = Some((keys, opened.code.clone()));
    let limits = Limits {
        // Read once in every round, after the signals. The first one asks.
        wall_clock: || {
            if ROUNDS.fetch_add(1, Ordering::AcqRel) == 1 {
                let (keys, code) = CODE.lock().unwrap().take().unwrap();
                keys.send(ConsoleInput::Line(Zeroizing::new(code))).unwrap();
                SIGNALS.store(1, Ordering::Release);
            }
            0
        },
        ..LIMITS
    };
    let mut mode = Mode {
        limits,
        listener: opened.listener,
        shared: opened.shared,
        expires_at_unix_seconds: u64::MAX,
        input: &input,
        signals: &SIGNALS,
        emit: &mut |_event| true,
    };
    assert_eq!(mode.await_code(), Err(EndReason::Cancelled));
    assert!(CODE.lock().unwrap().is_none());
}

#[test]
fn a_console_that_never_stops_typing_ends_the_mode() {
    let provider = provider();
    let running = start(&provider, provider.request(), LIMITS);
    // More than the mode takes: it is gone before the last one.
    let line = || ConsoleInput::Line(Zeroizing::new("12345678".into()));
    let sent = (0..1000)
        .take_while(|_| running.keys.as_ref().unwrap().send(line()).is_ok())
        .count();
    assert!(sent < 100, "{sent}");
    for _ in 1..20 {
        assert_eq!(running.event()["event"], "code_not_expected");
    }
    running.not_paired(EndReason::CodeNotEntered);
}

#[test]
fn it_expires_before_a_join_and_while_it_waits_for_the_code() {
    static AHEAD: AtomicU64 = AtomicU64::new(0);
    let provider = provider();
    let before = provider.files();
    let expired = Limits {
        serving: Duration::ZERO,
        ..LIMITS
    };
    start(&provider, provider.request(), expired).not_paired(EndReason::Expired);

    // The wall clock alone: the monotonic one stands still in a computer that sleeps.
    let limits = Limits {
        wall_clock: || unix_seconds() + AHEAD.load(Ordering::Acquire),
        ..LIMITS
    };
    let running = start(&provider, provider.request(), limits);
    let _joined = running.until_code();
    AHEAD.store(570, Ordering::Release);
    running.not_paired(EndReason::Expired);
    assert_eq!(provider.files(), before);
}

#[test]
fn an_enrollment_nobody_collects_is_reported_as_such() {
    static AHEAD: AtomicU64 = AtomicU64::new(0);
    let provider = provider();
    let limits = Limits {
        wall_clock: || unix_seconds() + AHEAD.load(Ordering::Acquire),
        ..LIMITS
    };
    // The end of the serving time by the wall clock, and a signal.
    for (signal, enrolled) in [(false, 1), (true, 2)] {
        AHEAD.store(0, Ordering::Release);
        let running = start(&provider, provider.request(), limits);
        let (_joiner, code) = running.until_code();
        running.type_line(&code);
        assert_eq!(running.event()["event"], "enrolled");
        if signal {
            running.signal();
        } else {
            AHEAD.store(600, Ordering::Release);
        }
        assert_eq!(running.event()["delivery"], "none");
        assert_eq!(list(&provider.state).unwrap().len(), enrolled);
        // Ended, so that the next one finds the state unlocked.
        running.finish().unwrap();
    }
}

#[test]
fn a_certificate_that_was_fetched_but_not_confirmed_is_only_sent() {
    let provider = provider();
    let limits = Limits {
        after_sent: Duration::from_millis(50),
        ..LIMITS
    };
    let running = start(&provider, provider.request(), limits);
    let (joiner, code) = running.until_code();
    running.type_line(&code);
    assert_eq!(running.event()["event"], "enrolled");
    running.client.ok(&joiner.status());
    assert_eq!(running.event()["delivery"], "sent");
}

#[test]
fn a_reply_under_way_is_finished_and_counted_before_the_mode_ends() {
    let (_keys, input) = sync_channel(1);
    // The certificate is being written when the signal comes.
    let mode = opened();
    mode.enroll();
    let answer = mode.shared.slow_reply(Some(Duration::ZERO));
    let (delivery, _) = in_mode(mode, LIMITS, &input, 1, |mode| mode.collect());
    assert_eq!(delivery, Delivery::Sent);
    answer.join().unwrap();

    // The third wrong proof is being answered; the farewell itself is over.
    let mode = opened();
    mode.shared.session().end(EndReason::TooManyFailures);
    let answer = mode.shared.slow_reply(None);
    let limits = Limits {
        farewell: Duration::ZERO,
        ..LIMITS
    };
    in_mode(mode, limits, &input, 0, |mode| {
        mode.finish_unpaired(EndReason::TooManyFailures);
        assert!(!mode.shared.answering());
    });
    answer.join().unwrap();
}

#[test]
fn a_reply_that_hangs_does_not_hold_the_mode() {
    let (_keys, input) = sync_channel(1);
    let mode = opened();
    mode.enroll();
    let hangs = mode.shared.stuck_reply();
    let (delivery, _) = in_mode(mode, LIMITS, &input, 1, |mode| mode.collect());
    assert_eq!(delivery, Delivery::None);
    drop(hangs);
}

#[test]
fn the_first_signal_still_tells_the_joiner_and_the_second_does_not_wait() {
    let limits = Limits {
        farewell: Duration::from_secs(300),
        ..LIMITS
    };
    let (_keys, input) = sync_channel(1);
    let mode = opened();
    mode.shared.session().end(EndReason::Cancelled);
    let address = mode.listener.local_addr().unwrap().to_string();
    let client = Client::new(&mode.provider.state, &address);
    let status = mode.joiner.status();
    let asking = std::thread::spawn(move || client.ok(&status));
    in_mode(mode, limits, &input, 1, |mode| {
        mode.finish_unpaired(EndReason::Cancelled);
        assert!(mode.shared.farewell_sent());
    });
    assert_eq!(asking.join().unwrap()["reason"], "cancelled");

    let provider = provider();
    let running = start(&provider, provider.request(), limits);
    let _joined = running.until_code();
    let asked = Instant::now();
    running.signal();
    running.signal();
    running.not_paired(EndReason::Cancelled);
    assert!(asked.elapsed() < limits.farewell);
}

#[test]
fn another_companion_does_not_take_the_joiners_farewell() {
    let mode = opened();
    mode.shared.session().end(EndReason::CodeMismatch);
    let other = TestJoiner::new(
        &Invitation::new(
            [1; 32],
            [2; 16],
            Zeroizing::new([3; 32]),
            u64::MAX,
            "127.0.0.1:1".into(),
        )
        .encode(),
        P256Request::new().der(),
        [6; 32],
    );
    let address = mode.listener.local_addr().unwrap().to_string();
    let client = Client::new(&mode.provider.state, &address);
    let served = |message: Value| {
        std::thread::scope(|scope| {
            let reply = scope.spawn(|| client.ok(&message));
            while !reply.is_finished() {
                mode.shared.accept(&mode.listener);
                std::thread::sleep(TICK);
            }
            while mode.shared.answering() {}
            assert_eq!(reply.join().unwrap()["reason"], "code_mismatch");
            mode.shared.farewell_sent()
        })
    };
    assert!(!served(other.join()));
    assert!(served(mode.joiner.status()));
}
