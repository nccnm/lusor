//! Entering the device's passcode, on the owner's explicit request only.
//!
//! One code is entered at most once. A code that did not work leaves a marker
//! (never the code) that refuses the next attempt, in this process or a later
//! one, until the device has been unlocked by hand: repeated wrong codes lock
//! an iPhone out, and can erase it.

use std::time::Duration;

use tokio::time::Instant;

use crate::orientation::Rect;
use crate::{Button, Error, Result, Session, wireless};

const PROMPT_TIMEOUT: Duration = Duration::from_secs(25);
const READ_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_UNREAD: u32 = 2;
const RESULT_TIMEOUT: Duration = Duration::from_secs(5);
const KEY_GAP: Duration = Duration::from_millis(150);
const POLL: Duration = Duration::from_millis(300);

/// What [`Session::unlock`] found or did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unlock {
    /// The device was not locked; nothing was entered.
    AlreadyUnlocked,
    /// The passcode was entered and the device is unlocked.
    Unlocked,
}

/// A visible passcode keypad.
struct Keypad {
    entered: usize,
    length: usize,
    keys: [(f64, f64); 10],
}

fn center((x, y, w, h): Rect) -> (f64, f64) {
    (x + w / 2.0, y + h / 2.0)
}

/// The centre of the button or key labelled `label`.
fn button(tree: &str, label: &str) -> Option<(f64, f64)> {
    let quoted = format!("label: '{label}'");
    tree.lines()
        .map(str::trim_start)
        .filter(|l| l.starts_with("Key,") || l.starts_with("Button,"))
        .find(|l| l.contains(&quoted))
        .and_then(|l| {
            let n: Vec<f64> = l
                .split_once("{{")?
                .1
                .split_once("}}")?
                .0
                .split(['{', '}', ','])
                .filter_map(|t| t.trim().parse().ok())
                .collect();
            match n[..] {
                [x, y, w, h] => Some(center((x, y, w, h))),
                _ => None,
            }
        })
}

fn has_prompt(tree: &str) -> bool {
    tree.contains("label: 'Passcode field'")
}

/// The digit keypad, or `None` for another screen or an alphanumeric prompt.
fn keypad(tree: &str) -> Option<Keypad> {
    let field = tree
        .lines()
        .find(|l| l.contains("label: 'Passcode field'"))?;
    let mut words = field.split_once("value: ")?.1.split(' ');
    let entered = words.next()?.parse().ok()?;
    let length = (words.next()? == "of")
        .then(|| words.next()?.parse().ok())
        .flatten()?;
    let mut keys = [(0.0, 0.0); 10];
    for (digit, key) in keys.iter_mut().enumerate() {
        *key = button(tree, &digit.to_string())?;
    }
    Some(Keypad {
        entered,
        length,
        keys,
    })
}

fn wrong() -> Error {
    Error::new("passcode_wrong", "the device did not accept the passcode")
}

impl Session {
    /// Unlock a locked device with its owner's numeric `passcode`. Lockdown
    /// says whether it worked. Needs the device's language to be English, since
    /// the prompt is found by its accessibility labels.
    ///
    /// # Errors
    /// `bad_request` for anything but 4 to 12 digits or the wrong length,
    /// `passcode_wrong` when it was not accepted, `passcode_refused` when an
    /// earlier one was not and the device has not been unlocked by hand since,
    /// `no_prompt` when no fresh keypad came up. Only `passcode_wrong` means
    /// digits were entered, except when the connection drops while typing.
    pub async fn unlock(&mut self, passcode: &str) -> Result<Unlock> {
        let digits = digits(passcode)?;
        if !self.locked().await? {
            wireless::set_passcode_refused(&self.phone.udid, false)?;
            return Ok(Unlock::AlreadyUnlocked);
        }
        self.refuse_after_a_wrong_passcode()?;
        let keypad = self.lock_screen_keypad().await?;
        self.enter(&keypad, &digits).await?;
        let deadline = Instant::now() + RESULT_TIMEOUT;
        while Instant::now() < deadline {
            if !self.locked().await? {
                wireless::set_passcode_refused(&self.phone.udid, false)?;
                return Ok(Unlock::Unlocked);
            }
            tokio::time::sleep(POLL).await;
        }
        Err(wrong())
    }

    /// Enter the passcode into the prompt an app such as Settings is showing.
    /// Same rules and errors as [`Session::unlock`].
    pub async fn enter_passcode(&mut self, passcode: &str) -> Result<()> {
        let digits = digits(passcode)?;
        self.refuse_after_a_wrong_passcode()?;
        let tree = self.tree().await?;
        let keypad = keypad(&tree).ok_or_else(|| no_prompt("no passcode keypad is showing"))?;
        self.enter(&keypad, &digits).await?;
        let deadline = Instant::now() + RESULT_TIMEOUT;
        while Instant::now() < deadline {
            if !has_prompt(&self.tree().await?) {
                return wireless::set_passcode_refused(&self.phone.udid, false);
            }
        }
        Err(wrong())
    }

    async fn locked(&self) -> Result<bool> {
        self.lock_reader()
            .ok_or_else(|| Error::new("closed", "the session is closed"))?
            .passcode_locked()
            .await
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

    /// Wake the display and bring the keypad up. A display that is still waking
    /// drops the swipe, so it is repeated until something shows.
    async fn lock_screen_keypad(&mut self) -> Result<Keypad> {
        self.press_button(Button::Home).await?;
        let deadline = Instant::now() + PROMPT_TIMEOUT;
        let mut unread = 0;
        while Instant::now() < deadline {
            let read = self
                .ax_state(false, Some(std::time::Instant::now() + READ_TIMEOUT))
                .await;
            let state = match read {
                Ok(state) => state,
                // SpringBoard can stop describing its screens altogether. The
                // keys cannot be found then, and are never guessed.
                Err(e) if e.code == crate::DEVICE_TIMEOUT => {
                    unread += 1;
                    if unread < MAX_UNREAD {
                        continue;
                    }
                    return Err(no_prompt(
                        "the device does not describe its lock screen; unlock it by hand",
                    ));
                }
                Err(e) => return Err(e),
            };
            let tree = state["a11y_tree"].as_str().unwrap_or_default();
            if let Some(keypad) = keypad(tree) {
                return Ok(keypad);
            }
            if has_prompt(tree) {
                return Err(no_prompt("the device asks for more than a numeric code"));
            }
            if let Some((x, y)) = button(tree, "Use Passcode") {
                self.tap(x, y).await?;
            } else {
                self.swipe_up().await?;
            }
        }
        Err(no_prompt("the passcode keypad did not come up"))
    }

    async fn enter(&mut self, keypad: &Keypad, digits: &[usize]) -> Result<()> {
        if keypad.entered != 0 {
            return Err(no_prompt("the passcode prompt already holds digits"));
        }
        if keypad.length != digits.len() {
            return Err(Error::new(
                "bad_request",
                format!("the device asks for {} digits", keypad.length),
            ));
        }
        // Set first: a crash or lost connection must not lead to a second try.
        wireless::set_passcode_refused(&self.phone.udid, true)?;
        for digit in digits {
            let (x, y) = keypad.keys[*digit];
            self.tap(x, y)
                .await
                .map_err(|e| Error::new(e.code, "a passcode key could not be pressed"))?;
            tokio::time::sleep(KEY_GAP).await;
        }
        Ok(())
    }
}

fn no_prompt(why: &str) -> Error {
    Error::new("no_prompt", format!("{why}; nothing was entered"))
}

fn digits(passcode: &str) -> Result<Vec<usize>> {
    let digits: Option<Vec<usize>> = passcode
        .bytes()
        .map(|b| b.is_ascii_digit().then(|| usize::from(b - b'0')))
        .collect();
    digits
        .filter(|d| (4..=12).contains(&d.len()))
        .ok_or_else(|| Error::new("bad_request", "the passcode must be 4 to 12 digits"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prompt(value: &str) -> String {
        let mut tree = format!(
            "Application, label: ' '\n  StaticText, {{{{0.0, 178.5}}, {{1180.0, 15.5}}}}, label: 'Passcode field', value: {value}\n"
        );
        for d in 0..10 {
            tree += &format!(
                "  Key, {{{{{d}00.0, 40.0}}, {{100.0, 100.0}}}}, identifier: '{d}', label: '{d}'\n"
            );
        }
        tree
    }

    #[test]
    fn reads_a_keypad() {
        let k = keypad(&prompt("0 of 6 values entered")).unwrap();
        assert_eq!((k.entered, k.length), (0, 6));
        assert_eq!(k.keys[4], (450.0, 90.0));
        assert_eq!(keypad(&prompt("2 of 4 values entered")).unwrap().entered, 2);
    }

    #[test]
    fn refuses_what_is_not_a_complete_keypad() {
        assert!(keypad(&prompt("")).is_none());
        assert!(keypad(&prompt("0 of 6 values entered").replace("label: '7'", "")).is_none());
        assert!(keypad("Application, label: 'Settings'").is_none());
        assert!(button("  StaticText, {{1, 2}, {3, 4}}, label: 'Cancel'", "Cancel").is_none());
    }

    #[test]
    fn accepts_digits_only() {
        assert_eq!(digits("0123").unwrap(), [0, 1, 2, 3]);
        for bad in ["", "123", "12a4", "1234567890123", "١٢٣٤"] {
            assert_eq!(digits(bad).unwrap_err().code, "bad_request");
        }
    }

    /// Turns the unlocked device `LUSOR_TEST_UDID` once around. In each
    /// orientation it opens a Settings page by its row, then locks the device
    /// and unlocks it with `LUSOR_PASSCODE`. For an iPad, whose Settings keep
    /// the rows on screen.
    #[tokio::test]
    #[ignore = "drives a real device"]
    async fn taps_and_unlocks_in_every_orientation() {
        let env = |name: &str| std::env::var(name).unwrap();
        let mut options = crate::ConnectOptions::system();
        options.udid = Some(env("LUSOR_TEST_UDID"));
        let mut s = crate::connect(options).await.unwrap();
        let pause = || tokio::time::sleep(Duration::from_secs(1));
        for row in ["Bluetooth", "Wi-Fi", "Bluetooth", "Wi-Fi"] {
            s.rotate(true).await.unwrap();
            pause().await;
            s.launch_app("com.apple.Preferences").await.unwrap();
            pause().await;
            // Leaves a search an earlier run may have left open.
            s.press_key("escape").await.unwrap();
            let orientation = s.orientation().await.unwrap();
            let find = |tree: &str| {
                let start = format!("label: '{row}, ");
                tree.lines()
                    .find(|l| l.contains("Button,") && l.contains(&start))
                    .map(str::to_owned)
            };
            let line = find(&s.tree().await.unwrap()).expect("the row is on screen");
            let label = line.split('\'').rev().nth(1).unwrap().to_owned();
            let (x, y) = button(&line, &label).unwrap();
            s.tap(x, y).await.unwrap();
            pause().await;
            let opened = find(&s.tree().await.unwrap()).is_some_and(|l| l.contains("Selected"));
            s.press_button(Button::Home).await.unwrap();
            pause().await;
            s.press_button(Button::Lock).await.unwrap();
            pause().await;
            let started = Instant::now();
            let unlocked = s.unlock(&env("LUSOR_PASSCODE")).await;
            println!(
                "{orientation:?}: {row} opened {opened}, {unlocked:?} in {:.1?}",
                started.elapsed()
            );
            assert!(opened);
            assert_eq!(unlocked.unwrap(), Unlock::Unlocked);
        }
        s.close().await;
    }
}
