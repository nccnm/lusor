# `lusor-ios-native`

MIT-licensed Rust driver for controlling iOS 27+ iPhones over USB, Wi-Fi, and Tailscale / RemotePairing tunnels on macOS, Linux, and Windows.

No Xcode installation, no WebDriverAgent build, no runner app on the phone, and no Apple Developer signing are required. The driver talks directly to iOS system services: lockdown pairing, CoreDevice tunnels, Remote Service Discovery (RSD), Cryptex1 Developer Disk Image (DDI) provisioning, HID touch and keyboard input, accessibility tree snapshots, screenshots, display streaming, pasteboard access, and Safari/WKWebView WebInspector.

## Transports and platforms

- **USB:** Direct connection through the host `usbmuxd` daemon (macOS built-in `usbmuxd`, Linux `usbmuxd`, or Windows Apple Mobile Device Service).
- **Direct Wi-Fi:** After `pair_wireless(udid)` once, `connect` reaches the device over the local network whenever `usbmuxd` does not list it, with no cable, companion app, or heartbeat. See [Direct Wi-Fi](#direct-wi-fi).
- **Wi-Fi through `usbmuxd`:** Local-network devices advertised by `usbmuxd` (discovered by `list_devices()` and `doctor()`), or pre-authenticated RemotePairing tunnels via `ConnectOptions::network`.
- **Tailscale and remote tunnels:** Pass a `NetOpener` in `ConnectOptions::network` wrapping an authenticated CoreDevice tunnel (RemotePairing pair-verify plus TLS-PSK). The userspace TCP stack, RSD, HID, accessibility tree, screenshots, and WebInspector run identically over the tunnel.
- **Platforms:** macOS (arm64 and x64), Linux, and Windows.

## Quick start

```rust
use lusor_ios_native::{Button, ConnectOptions, SwipeOpts, connect, doctor, list_devices};

# async fn run() -> lusor_ios_native::Result<()> {
let devices = list_devices().await?;
let report = doctor(None).await;
println!("{}", report.summary);

let mut session = connect(ConnectOptions::system()).await?;
let state = session.snapshot(false, None).await?;
session.tap(200.0, 400.0).await?;
session.swipe(300.0, 500.0, 60.0, 500.0, SwipeOpts::default()).await?;
session.type_text("hello", false, None).await?;
session.press_key("return").await?;
session.press_button(Button::Home).await?;
let _pid = session.open_app("com.apple.mobilesafari").await?;
let png = session.screenshot().await?;
let wi = session.cdp().await?;
let targets = wi.list_targets().await?;
wi.close();
session.close().await;
# let _ = (devices, state, png, targets);
# Ok(())
# }
```

## Orientation

Every point and frame is in points from the top left of the screen as it is turned, matching screenshots. `tap`, `swipe`, and accessibility frames convert to the device's native space internally, in all four orientations. `orientation()` and `screen_size()` report the current state, and `rotate(clockwise)` turns the interface. What a Home Screen widget shows is listed without a frame: iOS reports it relative to the widget and does not say where the widget is.

## Unlocking

`unlock(passcode)` wakes a locked device, swipes up to its prompt, and types the owner's numeric passcode once as keyboard input. It does not depend on key positions, orientation, or device language. Lockdown reports whether it worked. `enter_passcode(passcode)` types a 4 or 6 digit passcode into an empty prompt an app such as Settings is showing, recognized by its English accessibility label, and fails with `no_prompt` otherwise. The example CLI reads the passcode from `LUSOR_PASSCODE`; it is never logged or stored.

- A passcode that is not accepted returns `passcode_wrong`. Further attempts return `passcode_refused`, also from later processes, until the device was unlocked by hand and `unlock` has seen it unlocked.
- After a restart a device does not rejoin Wi-Fi until it is unlocked by hand once.

## Session guarantees

Requires a Tokio runtime. Open one `Session` per device. Every operation is bounded (60 s per connect step, 480 s DDI install, 30 s per verb, 10 s app launch/kill, 10 s per `usbmuxd` call). If a verb times out mid-message, the session marks itself `poisoned` so callers close and reconnect cleanly.

- **Front app tracking:** `session.front_reader().front_app()` reads the latest foreground app from `mobilenotifications` with zero extra phone I/O.
- **Pasteboard:** `pasteboard_text()` and `set_pasteboard_text()` read and write the general pasteboard through CoreDevice without bringing any app to the front. Tracing is disabled for both calls.
- **WebInspector (CDP):** `session.cdp()` connects to `com.apple.webinspector.shim.remote` (falling back to `com.apple.webinspector`) for listing Safari/WKWebView targets and forwarding WebKit Inspector Protocol JSON-RPC frames without auto-enabling `Runtime` or `Debugger`.

## Direct Wi-Fi

```bash
./target/release/examples/lusor-iphone --udid <UDID> wifi-pair
./target/release/examples/lusor-iphone --udid <UDID> screenshot screen.png
```

`pair_wireless` needs a device that already trusts this computer. It goes over USB when the device is attached, otherwise over the network if the device's Wi-Fi connections are on (`enable_wifi_connections`) and it is awake. No prompt appears, and the computer is listed on the device among its paired developer computers.

`connect` dials the last known address and searches Bonjour (`_remotepairing._tcp`) at the same time. Both sides prove their identity: a peer that does not hold the device's long-term key is refused with `wireless_impostor`. A sleeping device may answer at its last address without advertising itself, so a device whose address changed may have to be woken once.

Wireless pairings are stored as `<UDID>.plist` in `LUSOR_REMOTE_PAIRING_DIR`, or by default in `lusor/remote-pairing` under `%LOCALAPPDATA%`, `~/Library/Application Support`, or `$XDG_DATA_HOME`. They grant control of the device, so protect them like lockdown pairing records. Only IPv4 networks are searched.

## Pairing records

Pairing records are device access credentials and are never logged or included in errors. Every call handling a pairing record runs with `tracing` disabled so wire debug logs cannot expose sensitive fields.

- `UsbmuxdStore`: uses the system `usbmuxd` pairing store, reusing existing host trust without showing a new Trust prompt.
- `FilePairingStore`: stores `<dir>/<UDID>.plist` files in a dedicated absolute directory without writing to `usbmuxd`. Refuses relative paths, `.` or `..` segments, invalid UDIDs, and symlinks; writes atomically via a temporary file rename.
- `DefaultPairingStore::from_env()`: selects `FilePairingStore` when `LUSOR_LOCKDOWN_PAIRING_DIR` is set and non-blank, otherwise `UsbmuxdStore`.

## Example CLI

Build and run the bundled example binary:

```bash
cargo build --release -p lusor-ios-native --example lusor-iphone --jobs 2
./target/release/examples/lusor-iphone list
./target/release/examples/lusor-iphone doctor
./target/release/examples/lusor-iphone ax
./target/release/examples/lusor-iphone screenshot /tmp/screen.png
./target/release/examples/lusor-iphone tap 200 400
./target/release/examples/lusor-iphone type "hello world"
./target/release/examples/lusor-iphone webinspector list
./target/release/examples/lusor-iphone run "launch com.apple.camera" "wait 2000" "tap-on PhotoCapture"
```

`run` performs several commands over one connection and stops at the first that fails. iOS refuses a new display session while an app uses the camera or microphone ("The device microphone or camera is currently in use"), so start the camera inside the `run` that needs it. `ax`, `launch`, and `kill` on their own open no display session and work either way; launching another app closes the camera.

Set `LUSOR_IPHONE_TRACE` to configure tracing verbosity (defaults to `warn`). Pass `--udid <UDID>` when more than one device is visible.

## License

MIT License. See [LICENSE](LICENSE) and [../../NOTICE](../../NOTICE) for third-party MIT attributions (`jktcp` and `idevice`).
