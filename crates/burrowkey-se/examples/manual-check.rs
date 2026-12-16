//! Manual check of the Secure Enclave sealer: the cases the automated tests
//! cannot run because they need a person to touch the sensor.
//!
//! Run it from Terminal, at the Mac, and follow the instructions:
//!
//! ```text
//! cargo run -p burrowkey-se --example manual-check
//! ```
//!
//! Each step prints PASS, FAIL or SKIP with its timing.

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("manual-check needs macOS");
    std::process::exit(2);
}

#[cfg(target_os = "macos")]
fn main() {
    std::process::exit(mac::run());
}

#[cfg(target_os = "macos")]
mod mac {
    use std::io::{self, BufRead, Write};
    use std::time::{Duration, Instant};

    use burrowkey_core::sealer::{Access, DeviceSealer, SealError};
    use burrowkey_se::{SeError, SecureEnclaveSealer};

    const REASON: &str = "unlock the burrowkey vault (manual check)";
    const SECRET_KEY: &[u8; 32] = b"secret key S for the manual chk!";
    const VAULT_KEY: &[u8; 32] = b"vault key VK for the manual chk!";

    #[derive(Default)]
    struct Tally {
        pass: u32,
        fail: u32,
        skip: u32,
    }

    impl Tally {
        fn record(&mut self, step: &str, ok: bool, took: Option<Duration>, note: &str) {
            if ok {
                self.pass += 1;
            } else {
                self.fail += 1;
            }
            let word = if ok { "PASS" } else { "FAIL" };
            let time = took.map_or(String::new(), |d| format!(" [{} ms]", d.as_millis()));
            println!("{word} {step}{time} {note}\n");
        }

        fn skip(&mut self, step: &str, why: &str) {
            self.skip += 1;
            println!("SKIP {step}: {why}\n");
        }
    }

    fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
        let t = Instant::now();
        let r = f();
        (r, t.elapsed())
    }

    fn line(prompt: &str) -> String {
        print!("{prompt}");
        let _ = io::stdout().flush();
        let mut s = String::new();
        let _ = io::stdin().lock().read_line(&mut s);
        s.trim().to_lowercase()
    }

    fn pause(what: &str) {
        line(&format!("  >> {what}\n     Press Enter to start. "));
    }

    fn yes(question: &str) -> bool {
        line(&format!("  ?? {question} [y/n] ")).starts_with('y')
    }

    fn describe(e: &SeError) -> String {
        format!("error: {e}")
    }

    fn show<T>(r: &Result<T, SeError>) -> String {
        match r {
            Ok(_) => "ok".into(),
            Err(e) => describe(e),
        }
    }

    pub fn run() -> i32 {
        let mut t = Tally::default();
        println!("burrowkey-se manual check. Prompts will say: \"... {REASON}\".\n");

        let available = SecureEnclaveSealer::is_available();
        let biometry = SecureEnclaveSealer::biometry_enrolled();
        println!(
            "Secure Enclave available: {available}; Touch ID fingerprints enrolled: {biometry}\n"
        );
        if !available {
            t.record("Secure Enclave available", false, None, "");
            return 1;
        }

        let setup = SecureEnclaveSealer::new(REASON);

        // 1. Sealing never prompts.
        let (presence, took) = timed(|| setup.try_seal(Access::Presence, SECRET_KEY));
        let ok = presence.is_ok() && took < Duration::from_secs(2);
        t.record(
            "1 seal with Presence, no prompt expected",
            ok,
            Some(took),
            &show(&presence),
        );
        let Ok(presence) = presence else {
            return 1;
        };

        // 2. key_present never prompts.
        let (present, took) = timed(|| setup.key_present(&presence));
        t.record(
            "2 key_present, no prompt expected",
            present && took < Duration::from_secs(2),
            Some(took),
            &format!("present = {present}"),
        );

        // 3. Opening prompts, with our reason.
        pause("Step 3: ONE prompt will appear. Authenticate (Touch ID or your login password).");
        let s = SecureEnclaveSealer::new(REASON);
        let (opened, took) = timed(|| s.try_open(&presence));
        let ok = matches!(&opened, Ok(p) if &p[..] == SECRET_KEY);
        t.record(
            "3 open Presence blob after one prompt",
            ok,
            Some(took),
            &show(&opened),
        );
        let reason_shown = yes(&format!("Did the prompt include the words \"{REASON}\"?"));
        t.record("3b prompt shows the reason string", reason_shown, None, "");

        // 4. Cancelling is Cancelled, never KeyUnavailable.
        pause("Step 4: a prompt will appear. Click Cancel.");
        let s = SecureEnclaveSealer::new(REASON);
        let (cancelled, took) = timed(|| s.try_open(&presence));
        let ok = matches!(&cancelled, Err(e) if e.kind == SealError::Cancelled);
        t.record(
            "4 cancelled prompt reports Cancelled",
            ok,
            Some(took),
            &show(&cancelled),
        );
        let kept = s.key_present(&presence);
        t.record("4b key still present after the cancel", kept, None, "");

        // 5, 6. Biometry.
        let biometry_blob = if biometry {
            let (sealed, took) = timed(|| setup.try_seal(Access::Biometry, VAULT_KEY));
            let ok = sealed.is_ok() && took < Duration::from_secs(2);
            t.record(
                "5 seal with Biometry, no prompt expected",
                ok,
                Some(took),
                &show(&sealed),
            );
            sealed.ok()
        } else {
            t.skip("5 seal with Biometry", "no fingerprints enrolled");
            None
        };
        if let Some(blob) = &biometry_blob {
            pause("Step 6: ONE prompt will appear. Touch the sensor.");
            let s = SecureEnclaveSealer::new(REASON);
            let (opened, took) = timed(|| s.try_open(blob));
            let ok = matches!(&opened, Ok(p) if &p[..] == VAULT_KEY);
            t.record(
                "6 open Biometry blob after one touch",
                ok,
                Some(took),
                &show(&opened),
            );
        } else {
            t.skip("6 open Biometry blob", "nothing sealed in step 5");
        }

        // 7. One context for several operations: what an unlock by password
        // does (open secret_key.sealed, rebuild se_slot), plus a second
        // Presence open (secret_key.next) and the Touch ID blob.
        let second = setup.try_seal(Access::Presence, SECRET_KEY);
        pause(
            "Step 7: authenticate at the FIRST prompt with Touch ID (not the password). \
             Count the prompts you see until the step ends.",
        );
        let s = SecureEnclaveSealer::new(REASON);
        let (a, took_a) = timed(|| s.try_open(&presence));
        println!(
            "     open secret_key.sealed (Presence): {} [{} ms]",
            show(&a),
            took_a.as_millis()
        );
        let (rebuilt, took_b) = timed(|| s.try_seal(Access::Biometry, VAULT_KEY));
        println!(
            "     rebuild se_slot (seal Biometry):   {} [{} ms]",
            show(&rebuilt),
            took_b.as_millis()
        );
        let (b, took_c) = match &second {
            Ok(blob) => timed(|| s.try_open(blob)),
            Err(e) => (Err(*e), Duration::ZERO),
        };
        println!(
            "     open a second Presence blob:       {} [{} ms]",
            show(&b),
            took_c.as_millis()
        );
        let mut ok = a.is_ok() && b.is_ok();
        if let Some(blob) = &biometry_blob {
            let (c, took_d) = timed(|| s.try_open(blob));
            println!(
                "     open the Biometry blob:            {} [{} ms]",
                show(&c),
                took_d.as_millis()
            );
            ok &= c.is_ok();
        }
        let count = line("  ?? How many prompts did you see in step 7? ");
        t.record(
            "7 one context: open + seal + open (+ Biometry open) with one prompt",
            ok && count == "1",
            Some(took_a + took_b + took_c),
            &format!("prompts seen: {count}"),
        );

        // 8. Ending the session asks again.
        s.end_session();
        pause("Step 8: a prompt should appear again (the session ended). Click Cancel.");
        let (again, took) = timed(|| s.try_open(&presence));
        let ok = matches!(&again, Err(e) if e.kind == SealError::Cancelled);
        t.record(
            "8 after end_session the next open prompts again",
            ok,
            Some(took),
            &show(&again),
        );

        // 9. A deadline cancels a prompt nobody answers (the SSH agent's).
        pause("Step 9: a prompt will appear. Do NOT answer it; it should close by itself in 5 seconds.");
        let s = SecureEnclaveSealer::new(REASON).with_prompt_deadline(Duration::from_secs(5));
        let (expired, took) = timed(|| s.try_open(&presence));
        let ok = matches!(&expired, Err(e) if e.kind == SealError::Cancelled)
            && took >= Duration::from_secs(4)
            && took < Duration::from_secs(15);
        t.record(
            "9 an unanswered prompt is cancelled at its deadline",
            ok,
            Some(took),
            &show(&expired),
        );
        let closed = yes("Did the prompt close by itself?");
        t.record("9b the prompt closed without you", closed, None, "");

        println!("{} PASS, {} FAIL, {} SKIP", t.pass, t.fail, t.skip);
        i32::from(t.fail > 0)
    }
}
