//! Entering the device's passcode, on the owner's explicit request only.
//!
//! The code goes in as keyboard input, so nothing depends on where the keys
//! are, on the orientation, on the device's language, or on reading the screen,
//! which iOS often leaves unanswered while locked.
//!
//! One code is entered at most once. A code that did not work leaves a marker
//! (never the code) that refuses the next attempt, in this process or a later
//! one, until the device has been unlocked by hand: repeated wrong codes lock
//! an iPhone out, and can erase it.

use std::time::Duration;

use tokio::time::{Instant, sleep};

use crate::{Button, Error, Result, Session, wireless};

/// From Home until a dark display takes a swipe.
const WAKE: Duration = Duration::from_millis(1500);
/// From the swipe until the prompt takes keys.
const OPEN: Duration = Duration::from_millis(1000);
/// From the first key until the passcode prompt has come up.
const PROMPT: Duration = Duration::from_millis(800);
/// Between digits: full typing speed can outrun the prompt.
const KEY_GAP: Duration = Duration::from_millis(80);
/// A complete 4 or 6 digit code submits itself within this time.
const SUBMIT: Duration = Duration::from_secs(2);
const RESULT_TIMEOUT: Duration = Duration::from_secs(4);
const POLL: Duration = Duration::from_millis(200);
const MAX_DIGITS: usize = 12;

/// What [`Session::unlock`] found or did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unlock {
    /// The device was not locked; nothing was entered.
    AlreadyUnlocked,
    /// The passcode was entered and the device is unlocked.
    Unlocked,
}

/// Whether an app shows an empty passcode prompt.
fn empty_prompt(tree: &str) -> bool {
    tree.lines()
        .any(|l| l.contains("label: 'Passcode field'") && l.contains("value: 0 of "))
}

fn check(passcode: &str) -> Result<()> {
    let numeric = passcode.bytes().all(|b| b.is_ascii_digit());
    if numeric && (4..=MAX_DIGITS).contains(&passcode.len()) {
        Ok(())
    } else {
        Err(Error::new(
            "bad_request",
            "the passcode must be 4 to 12 digits",
        ))
    }
}

fn wrong() -> Error {
    Error::new("passcode_wrong", "the device did not accept the passcode")
}

impl Session {
    /// Unlock a locked device with its owner's numeric `passcode`. Lockdown
    /// says whether it worked.
    ///
    /// # Errors
    /// `bad_request` for anything but 4 to 12 digits, `passcode_wrong` when it
    /// was not accepted, `passcode_refused` (nothing entered) when an earlier
    /// one was not and the device has not been unlocked by hand since.
    pub async fn unlock(&mut self, passcode: &str) -> Result<Unlock> {
        check(passcode)?;
        if !self.locked().await? {
            wireless::set_passcode_refused(&self.phone.udid, false)?;
            return Ok(Unlock::AlreadyUnlocked);
        }
        self.refuse_after_a_wrong_passcode()?;
        // A dark display takes only Home, and a lit lock screen drops keys
        // until a swipe up has opened its prompt. The first digit then turns a
        // Touch ID or Face ID prompt into the passcode one.
        self.press_button(Button::Home).await?;
        sleep(WAKE).await;
        self.swipe_up().await?;
        sleep(OPEN).await;
        self.type_text("0", false, None).await?;
        sleep(PROMPT).await;
        // Clear it, and whatever an interrupted attempt left there.
        for _ in 0..MAX_DIGITS {
            self.press_key("delete").await?;
        }
        sleep(KEY_GAP).await;
        self.enter(passcode).await?;
        if !self.unlocks_within(SUBMIT).await? {
            // A code of the owner's own length waits for Return. On an empty
            // prompt it does nothing.
            self.press_key("return").await?;
            if !self.unlocks_within(RESULT_TIMEOUT).await? {
                return Err(wrong());
            }
        }
        wireless::set_passcode_refused(&self.phone.udid, false)?;
        Ok(Unlock::Unlocked)
    }

    /// Enter a 4 or 6 digit passcode into the prompt an app such as Settings is
    /// showing. The prompt is recognised by its English accessibility label, so
    /// that the code is never typed anywhere else.
    ///
    /// # Errors
    /// As [`Session::unlock`], and `no_prompt` (nothing entered) when no empty
    /// prompt is showing.
    pub async fn enter_passcode(&mut self, passcode: &str) -> Result<()> {
        check(passcode)?;
        self.refuse_after_a_wrong_passcode()?;
        if !empty_prompt(&self.tree().await?) {
            return Err(Error::new(
                "no_prompt",
                "no empty passcode prompt is showing; nothing was entered",
            ));
        }
        self.enter(passcode).await?;
        sleep(SUBMIT).await;
        if self.tree().await?.contains("label: 'Passcode field'") {
            return Err(wrong());
        }
        wireless::set_passcode_refused(&self.phone.udid, false)
    }

    async fn enter(&mut self, passcode: &str) -> Result<()> {
        // Set first: a crash or lost connection must not lead to a second try.
        wireless::set_passcode_refused(&self.phone.udid, true)?;
        for digit in passcode.split_inclusive(|_: char| true) {
            self.type_text(digit, false, None).await?;
            sleep(KEY_GAP).await;
        }
        Ok(())
    }

    async fn locked(&self) -> Result<bool> {
        self.lock_reader()
            .ok_or_else(|| Error::new("closed", "the session is closed"))?
            .passcode_locked()
            .await
    }

    async fn unlocks_within(&self, limit: Duration) -> Result<bool> {
        let deadline = Instant::now() + limit;
        loop {
            if !self.locked().await? {
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            sleep(POLL).await;
        }
    }

    async fn tree(&mut self) -> Result<String> {
        let state = self.ax_state(false, None).await?;
        Ok(state["a11y_tree"].as_str().unwrap_or_default().to_owned())
    }

    fn refuse_after_a_wrong_passcode(&self) -> Result<()> {
        if wireless::passcode_refused(&self.phone.udid)? {
            return Err(Error::new(
                "passcode_refused",
                "the last passcode was not accepted; unlock the device by hand, then run unlock once while it is unlocked",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_only_an_empty_prompt() {
        let field = |v: &str| format!("  StaticText, label: 'Passcode field', value: {v}");
        assert!(empty_prompt(&field("0 of 6 values entered")));
        assert!(!empty_prompt(&field("2 of 6 values entered")));
        assert!(!empty_prompt("  SearchField, value: 0 of 6 values entered"));
    }

    #[test]
    fn accepts_digits_only() {
        assert!(check("0123").is_ok() && check("012345678901").is_ok());
        for bad in ["", "123", "12a4", "1234567890123", "١٢٣٤"] {
            assert_eq!(check(bad).unwrap_err().code, "bad_request");
        }
    }

    async fn device() -> (Session, String) {
        let env = |name: &str| std::env::var(name).unwrap();
        let mut options = crate::ConnectOptions::system();
        options.udid = Some(env("LUSOR_TEST_UDID"));
        let session = crate::connect(options).await.unwrap();
        (session, env("LUSOR_PASSCODE"))
    }

    /// Locks the device `LUSOR_TEST_UDID` and unlocks it with `LUSOR_PASSCODE`,
    /// eight times, in the orientation it is in.
    #[tokio::test]
    #[ignore = "drives a real device"]
    async fn unlocks_a_device() {
        let (mut s, passcode) = device().await;
        for _ in 0..8 {
            if !s.locked().await.unwrap() {
                s.press_button(Button::Lock).await.unwrap();
                sleep(Duration::from_secs(3)).await;
            }
            let orientation = s.orientation().await.unwrap();
            let started = Instant::now();
            let unlocked = s.unlock(&passcode).await;
            println!("{orientation:?}: {unlocked:?} in {:.1?}", started.elapsed());
            assert_eq!(unlocked.unwrap(), Unlock::Unlocked);
            sleep(Duration::from_secs(1)).await;
        }
        s.close().await;
    }

    /// Turns the unlocked iPad `LUSOR_TEST_UDID` once around and opens a
    /// Settings page by its row in each orientation. Needs rotation unlocked.
    #[tokio::test]
    #[ignore = "drives a real device"]
    async fn taps_in_every_orientation() {
        let (mut s, _) = device().await;
        let pause = || sleep(Duration::from_secs(1));
        for row in ["Bluetooth", "Wi-Fi", "Bluetooth", "Wi-Fi"] {
            s.rotate(true).await.unwrap();
            pause().await;
            s.launch_app("com.apple.Preferences").await.unwrap();
            pause().await;
            let start = format!("label: '{row}, ");
            let find = |tree: String| tree.lines().find(|l| l.contains(&start)).map(str::to_owned);
            let line = find(s.tree().await.unwrap()).expect("the row is on screen");
            let frame: Vec<f64> = line
                .split(['{', '}', ','])
                .filter_map(|t| t.trim().parse().ok())
                .take(4)
                .collect();
            s.tap(frame[0] + frame[2] / 2.0, frame[1] + frame[3] / 2.0)
                .await
                .unwrap();
            pause().await;
            let opened = find(s.tree().await.unwrap()).is_some_and(|l| l.contains("Selected"));
            println!("{:?}: {row} opened {opened}", s.orientation().await);
            assert!(opened);
        }
        s.close().await;
    }
}
