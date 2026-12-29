//! Drive an iOS 27+ iPhone over USB or Wi-Fi with `lusor-ios-native`.
//!
//! Pairing records come from and go to the system `usbmuxd` store (or
//! `LUSOR_LOCKDOWN_PAIRING_DIR`); they are never printed, and `idevice`
//! tracing stays off during every call that carries one. `LUSOR_IPHONE_TRACE`
//! sets the tracing filter for everything else (default `warn`).

use std::time::{Duration, Instant};

use lusor_ios_native::webinspector::{TargetFrame, parse_target_frame, wrap_target_message};
use lusor_ios_native::{
    Button, ConnectOptions, Session, Unlock, WebInspectorClient, connect, doctor, kill_app,
    launch_app, list_devices, pair_wireless, read_screen,
};

const USAGE: &str = "usage: lusor-iphone [--udid UDID] <command>
  list                          iOS devices visible via usbmuxd (USB and Wi-Fi, no connect)
  doctor                        check usbmuxd, attached devices, pairing, Developer Mode, and DDI
  wifi-pair                     register this computer for use over Wi-Fi (run once; without USB pass --udid)
  info                          connect and print device info
  smoke [--out FILE.png]        screenshot, AX tree, Home, page swipe left/right, AX again
  tap X Y                       points from the top left of the screen as it is turned, as in ax
  long-press X Y MS
  swipe X1 Y1 X2 Y2
  button home|lock|volume-up|volume-down
  key return|delete|tab|escape
  rotate left|right             turn the interface by 90 degrees
  unlock                        unlock with the passcode in LUSOR_PASSCODE; never retries a wrong one
  passcode                      enter LUSOR_PASSCODE into the prompt an app is showing
  restart                       restart the device; Wi-Fi returns after it is unlocked by hand once
  type TEXT [--clear]
  tap-on TEXT                   the one element with this label or identifier in ax
  launch BUNDLE_ID              open an app without opening a display session
  kill BUNDLE_ID                stop a running app without opening a display session
  screenshot FILE.png
  ax [--full]                   accessibility tree and screen bounds JSON; opens no display session
  webinspector list             list RSD inspector services and Safari/WKWebView targets
  webinspector dom APP PAGE     passive DOM.getDocument + DOM.getOuterHTML read
  run STEP...                   commands above, one quoted argument each, over one connection;
                                also `wait MS`. Stops at the first that fails. iOS refuses new
                                display sessions while the camera is on, so use this for it:
                                run \"launch com.apple.camera\" \"wait 2000\" \"tap-on PhotoCapture\"";

struct Stderr;
impl log::Log for Stderr {
    fn enabled(&self, m: &log::Metadata) -> bool {
        m.level() <= log::Level::Info
    }
    fn log(&self, r: &log::Record) {
        if self.enabled(r.metadata()) {
            eprintln!("{} {} {}", r.level(), r.target(), r.args());
        }
    }
    fn flush(&self) {}
}

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1)
}

enum Cmd {
    List,
    Doctor,
    WifiPair,
    Rotate(bool),
    Unlock,
    Passcode,
    Restart,
    Info,
    Smoke(Option<String>),
    Tap(f64, f64),
    LongPress(f64, f64, u32),
    Swipe(f64, f64, f64, f64),
    Button(Button),
    Key(String),
    Type(String, bool),
    Launch(String),
    Kill(String),
    Screenshot(String),
    Ax(bool),
    WebInspectorList,
    WebInspectorDom(String, u64),
    TapOn(String),
    Wait(u64),
    Run(Vec<Cmd>),
}

/// Everything is parsed and checked before anything connects.
fn parse(mut a: Vec<String>) -> (Option<String>, Cmd) {
    if a.is_empty() || a.iter().any(|x| x == "--help" || x == "-h" || x == "help") {
        println!("{USAGE}");
        std::process::exit(if a.is_empty() { 2 } else { 0 });
    }
    let mut opt = |name: &str| -> Option<String> {
        let i = a.iter().position(|x| x == name)?;
        let v = a
            .get(i + 1)
            .cloned()
            .unwrap_or_else(|| die(format!("{name} needs a value")));
        a.drain(i..i + 2);
        Some(v)
    };
    let udid = opt("--udid");
    if a.first().is_some_and(|x| x == "run") {
        if a.len() == 1 {
            die(format!("run needs a step\n{USAGE}"));
        }
        return (
            udid,
            Cmd::Run(a[1..].iter().map(|x| parse_step(x)).collect()),
        );
    }
    (udid, parse_cmd(a))
}

/// One `run` step: the command, then its arguments. Text is taken whole.
fn parse_step(step: &str) -> Cmd {
    let (name, rest) = step.trim().split_once(' ').unwrap_or((step.trim(), ""));
    match name {
        "type" => Cmd::Type(rest.to_owned(), false),
        "tap-on" => Cmd::TapOn(rest.to_owned()),
        "wait" => Cmd::Wait(
            rest.parse()
                .unwrap_or_else(|_| die("wait needs milliseconds")),
        ),
        "list" | "doctor" | "wifi-pair" | "run" => die(format!("{name} cannot be a step")),
        _ => parse_cmd(step.split_whitespace().map(str::to_owned).collect()),
    }
}

fn parse_cmd(mut a: Vec<String>) -> Cmd {
    let out = a.iter().position(|x| x == "--out").map(|i| {
        if i + 1 == a.len() {
            die("--out needs a value");
        }
        a.drain(i..i + 2).nth(1).unwrap_or_default()
    });
    let mut flag = |name: &str| {
        a.iter()
            .position(|x| x == name)
            .map(|i| a.remove(i))
            .is_some()
    };
    let clear = flag("--clear");
    let full = flag("--full");
    let n = |i: usize| -> f64 {
        a.get(i).and_then(|s| s.parse().ok()).unwrap_or_else(|| {
            die(format!(
                "argument {i} of {} must be a number\n{USAGE}",
                a[0]
            ))
        })
    };
    let s = |i: usize| -> String {
        a.get(i)
            .cloned()
            .unwrap_or_else(|| die(format!("{} needs an argument\n{USAGE}", a[0])))
    };
    let Some(name) = a.first().cloned() else {
        println!("{USAGE}");
        std::process::exit(2);
    };
    match name.as_str() {
        "list" => Cmd::List,
        "doctor" => Cmd::Doctor,
        "wifi-pair" => Cmd::WifiPair,
        "info" => Cmd::Info,
        "smoke" => Cmd::Smoke(out),
        "tap" => Cmd::Tap(n(1), n(2)),
        "long-press" => Cmd::LongPress(n(1), n(2), n(3) as u32),
        "swipe" => Cmd::Swipe(n(1), n(2), n(3), n(4)),
        "button" => Cmd::Button(s(1).parse().unwrap_or_else(|e| die(e))),
        "key" => Cmd::Key(s(1)),
        "rotate" => match s(1).as_str() {
            "left" => Cmd::Rotate(false),
            "right" => Cmd::Rotate(true),
            other => die(format!("unknown direction {other}\n{USAGE}")),
        },
        "unlock" => Cmd::Unlock,
        "passcode" => Cmd::Passcode,
        "restart" => Cmd::Restart,
        "type" => Cmd::Type(s(1), clear),
        "launch" => Cmd::Launch(s(1)),
        "kill" => Cmd::Kill(s(1)),
        "screenshot" => Cmd::Screenshot(s(1)),
        "ax" => Cmd::Ax(full),
        "webinspector" => match s(1).as_str() {
            "list" => Cmd::WebInspectorList,
            "dom" => {
                let app_id = s(2);
                let page_id: u64 = s(3)
                    .parse()
                    .unwrap_or_else(|_| die("webinspector dom PAGE must be an unsigned integer"));
                Cmd::WebInspectorDom(app_id, page_id)
            }
            other => die(format!("unknown webinspector subcommand {other}\n{USAGE}")),
        },
        "tap-on" => Cmd::TapOn(s(1)),
        other => die(format!("unknown command {other}\n{USAGE}")),
    }
}

async fn open(udid: Option<String>) -> Session {
    let mut o = ConnectOptions::system();
    o.udid = udid;
    o.progress = Some(Box::new(|s, d| eprintln!("[{s}] {d}")));
    let t = Instant::now();
    let s = connect(o).await.unwrap_or_else(|e| die(e));
    let p = &s.phone;
    let (w, h) = p.points();
    eprintln!(
        "connected in {} ms: {} ({}, iOS {}, {w}x{h} pt)",
        t.elapsed().as_millis(),
        p.name,
        p.model,
        p.ios_version
    );
    s
}

fn ok(r: lusor_ios_native::Result<()>, what: &str) -> Result<(), String> {
    r.map_err(|e| format!("{what}: {e}"))?;
    println!("{what}: ok");
    Ok(())
}

/// The center of the one element whose label or identifier is `text`.
fn find(tree: &str, text: &str) -> Result<(f64, f64), String> {
    let (label, id) = (
        format!(", label: '{text}'"),
        format!(", identifier: '{text}'"),
    );
    let found: Vec<&str> = tree
        .lines()
        .filter(|l| l.contains(&label) || l.contains(&id))
        .collect();
    let [line] = found[..] else {
        return Err(format!("{} elements match '{text}'", found.len()));
    };
    let frame: Vec<f64> = line
        .split_once(", {{")
        .and_then(|(_, rest)| rest.split_once("}}"))
        .map(|(frame, _)| frame.split(['{', '}', ',']))
        .into_iter()
        .flatten()
        .filter_map(|n| n.trim().parse().ok())
        .collect();
    let [x, y, w, h] = frame[..] else {
        return Err(format!("'{text}' has no position"));
    };
    Ok((x + w / 2.0, y + h / 2.0))
}

fn passcode() -> String {
    std::env::var("LUSOR_PASSCODE").unwrap_or_else(|_| die("set LUSOR_PASSCODE first"))
}

fn summary(j: &serde_json::Value) -> String {
    let head: Vec<&str> = j["a11y_tree"]
        .as_str()
        .unwrap_or("")
        .lines()
        .take(12)
        .collect();
    format!(
        "{} nodes, app {}, metrics {}\n{}",
        j["metrics"]["nodes_emitted"],
        j["phone_state"]["currentApp"],
        j["metrics"]["timing"],
        head.join("\n")
    )
}

/// The connect future outgrows the 1 MiB main thread stack of Windows.
const STACK: usize = 8 << 20;

fn main() {
    std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_stack_size(STACK)
                .enable_all()
                .build()
                .unwrap_or_else(|e| die(e))
                .block_on(run());
        })
        .unwrap_or_else(|e| die(e))
        .join()
        .unwrap_or_else(|_| std::process::exit(101));
}

async fn run() {
    static L: Stderr = Stderr;
    let _ = log::set_logger(&L);
    log::set_max_level(log::LevelFilter::Info);
    let filter = std::env::var("LUSOR_IPHONE_TRACE").unwrap_or_else(|_| "warn".into());
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
        .with_writer(std::io::stderr)
        .init();

    let (udid, cmd) = parse(std::env::args().skip(1).collect());
    match cmd {
        Cmd::List => {
            for d in list_devices().await.unwrap_or_else(|e| die(e)) {
                println!("{}\t{}", d.udid, d.connection.label());
            }
            return;
        }
        Cmd::Doctor => {
            let report = doctor(udid.as_deref()).await;
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_else(|e| die(e))
            );
            if !report.ready {
                std::process::exit(1);
            }
            return;
        }
        Cmd::WifiPair => {
            let udid = pair_wireless(udid.as_deref())
                .await
                .unwrap_or_else(|e| die(e));
            println!("{udid} is paired for Wi-Fi");
            return;
        }
        Cmd::Kill(bundle) => {
            match kill_app(udid.as_deref(), &bundle)
                .await
                .unwrap_or_else(|e| die(e))
            {
                Some(pid) => println!("killed pid {pid}"),
                None => println!("not running"),
            }
            return;
        }
        Cmd::Ax(full) => match read_screen(udid.as_deref(), full).await {
            Ok(state) => {
                println!("{}", serde_json::to_string_pretty(&state).unwrap());
                return;
            }
            // Opening a session installs them.
            Err(e) if e.code == "ddi_missing" => {}
            Err(e) => die(e),
        },
        Cmd::Launch(bundle) => {
            let pid = launch_app(udid.as_deref(), &bundle)
                .await
                .unwrap_or_else(|e| die(e));
            println!("pid {pid}");
            return;
        }
        _ => {}
    }
    let steps = match cmd {
        Cmd::Run(steps) => steps,
        cmd => vec![cmd],
    };
    let mut s = open(udid).await;
    let mut done = Ok(());
    for step in steps {
        done = exec(&mut s, step).await;
        if done.is_err() {
            break;
        }
    }
    // Close first: it lets the last input finish on the device.
    s.close().await;
    if let Err(e) = done {
        die(e);
    }
}

async fn exec(s: &mut Session, cmd: Cmd) -> Result<(), String> {
    let text = |e: lusor_ios_native::Error| e.to_string();
    match cmd {
        Cmd::List | Cmd::Doctor | Cmd::WifiPair | Cmd::Run(_) => unreachable!(),
        Cmd::Wait(ms) => tokio::time::sleep(Duration::from_millis(ms)).await,
        Cmd::TapOn(t) => {
            let state = s.ax_state(false, None).await.map_err(text)?;
            let (x, y) = find(state["a11y_tree"].as_str().unwrap_or_default(), &t)?;
            ok(s.tap(x, y).await, &format!("tap-on {t}"))?;
        }
        Cmd::Kill(b) => match s.kill_app(&b).await.map_err(text)? {
            Some(pid) => println!("killed pid {pid}"),
            None => println!("not running"),
        },
        Cmd::Info => println!("{:#?}", s.phone),
        Cmd::Tap(x, y) => ok(s.tap(x, y).await, "tap")?,
        Cmd::LongPress(x, y, ms) => ok(s.long_press(x, y, ms).await, "long-press")?,
        Cmd::Swipe(a, b, c, d) => ok(
            s.swipe(a, b, c, d, Default::default()).await.map(|_| ()),
            "swipe",
        )?,
        Cmd::Button(b) => ok(s.press_button(b).await, "button")?,
        Cmd::Rotate(right) => ok(s.rotate(right).await, "rotate")?,
        Cmd::Unlock => match s.unlock(&passcode()).await {
            Ok(Unlock::Unlocked) => println!("unlocked"),
            Ok(Unlock::AlreadyUnlocked) => println!("already unlocked"),
            Err(e) => return Err(text(e)),
        },
        Cmd::Passcode => ok(s.enter_passcode(&passcode()).await, "passcode")?,
        Cmd::Restart => ok(s.restart_phone().await, "restart")?,
        Cmd::Key(k) => println!("{}", s.press_key(&k).await.map_err(text)?),
        Cmd::Type(t, clear) => println!("{}", s.type_text(&t, clear, None).await.map_err(text)?),
        Cmd::Launch(b) => println!("pid {}", s.launch_app(&b).await.map_err(text)?),
        Cmd::Screenshot(path) => {
            let png = s.screenshot_png().await.map_err(text)?;
            std::fs::write(&path, &png).map_err(|e| e.to_string())?;
            println!("screenshot: {} B -> {path}", png.len());
        }
        Cmd::Ax(full) => println!(
            "{}",
            serde_json::to_string_pretty(&s.ax_state(full, None).await.map_err(text)?).unwrap()
        ),
        Cmd::WebInspectorList => run_webinspector_list(s).await,
        Cmd::WebInspectorDom(app_id, page_id) => run_webinspector_dom(s, &app_id, page_id).await,
        Cmd::Smoke(out) => {
            let (w, h) = s.screen_size().await.map_err(text)?;
            let t = Instant::now();
            let png = s.screenshot_png().await.map_err(text)?;
            println!(
                "screenshot: {} B PNG in {} ms",
                png.len(),
                t.elapsed().as_millis()
            );
            if let Some(p) = &out {
                std::fs::write(p, &png).map_err(|e| e.to_string())?;
                println!("screenshot written to {p}");
            }
            ok(s.press_button(Button::Home).await, "button home")?;
            ok(
                s.swipe(w * 0.8, h * 0.5, w * 0.2, h * 0.5, Default::default())
                    .await
                    .map(|_| ()),
                "swipe left",
            )?;
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            ok(
                s.swipe(w * 0.2, h * 0.5, w * 0.8, h * 0.5, Default::default())
                    .await
                    .map(|_| ()),
                "swipe right",
            )?;
            let t = Instant::now();
            match s.ax_state(false, None).await {
                Ok(j) => println!("ax in {} ms: {}", t.elapsed().as_millis(), summary(&j)),
                Err(e) => return Err(format!("ax: {e}")),
            }
        }
    }
    Ok(())
}

async fn run_webinspector_list(s: &Session) {
    let services = s.rsd_service_names();
    let inspector_services: Vec<&String> = services
        .iter()
        .filter(|name| name.to_ascii_lowercase().contains("webinspector"))
        .collect();
    println!(
        "rsd services: {} total, {} matching webinspector: {:?}",
        services.len(),
        inspector_services.len(),
        inspector_services
    );
    let Some(opener) = s.webinspector_opener() else {
        die("no webinspector RSD service advertised on this iPhone");
    };
    let client = WebInspectorClient::connect(opener)
        .await
        .unwrap_or_else(|e| die(format!("webinspector connect: {e}")));
    let targets = client
        .list_targets()
        .await
        .unwrap_or_else(|e| die(format!("webinspector list_targets: {e}")));
    let output: Vec<serde_json::Value> = targets
        .iter()
        .map(|t| {
            serde_json::json!({
                "targetId": t.target_id(),
                "appId": t.app_id,
                "bundleId": t.app_bundle_id,
                "appName": t.app_name,
                "pageId": t.page_id,
                "type": t.target_type,
                "title": t.title,
                "url": t.url,
            })
        })
        .collect();
    println!(
        "{}",
        serde_json::to_string_pretty(&output).unwrap_or_else(|_| "[]".to_string())
    );
    client.close();
}

async fn run_webinspector_dom(s: &Session, app_id: &str, page_id: u64) {
    let Some(opener) = s.webinspector_opener() else {
        die("no webinspector RSD service advertised on this iPhone");
    };
    let client = WebInspectorClient::connect(opener)
        .await
        .unwrap_or_else(|e| die(format!("webinspector connect: {e}")));
    let targets = client.list_targets().await.unwrap_or_default();
    let target = targets
        .iter()
        .find(|t| t.app_id == app_id && t.page_id == page_id);
    let expect_target_routing = target.is_none_or(|t| t.uses_target_routing());

    let (sender_key, mut rx) = client
        .attach_target(app_id, page_id)
        .await
        .unwrap_or_else(|e| die(format!("webinspector attach: {e}")));

    let read_result = read_passive_dom(
        &client,
        app_id,
        page_id,
        &sender_key,
        &mut rx,
        expect_target_routing,
    )
    .await;
    let _ = client.detach_target(app_id, page_id, &sender_key).await;
    client.close();

    match read_result {
        Ok((doc_url, html)) => {
            let snippet: String = html.chars().take(2000).collect();
            println!("url: {doc_url}");
            println!("outerHTML bytes: {}", html.len());
            println!("{snippet}");
        }
        Err(err) => die(err),
    }
}

async fn read_passive_dom(
    client: &WebInspectorClient,
    app_id: &str,
    page_id: u64,
    sender_key: &str,
    rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
    expect_target_routing: bool,
) -> Result<(String, String), String> {
    let mut webkit_target_id: Option<String> = None;
    let mut next_outer_id = 1000u64;

    if expect_target_routing {
        let wait_until = Instant::now() + Duration::from_secs(3);
        while webkit_target_id.is_none() {
            let Some(remaining) = wait_until.checked_duration_since(Instant::now()) else {
                break;
            };
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Some(bytes)) => {
                    if let Ok(TargetFrame::TargetCreated {
                        target_id,
                        target_type,
                        is_provisional,
                        ..
                    }) = parse_target_frame(&bytes)
                        && (target_type == "page" || target_type.is_empty())
                        && (!is_provisional || webkit_target_id.is_none())
                    {
                        webkit_target_id = Some(target_id);
                    }
                }
                Ok(None) => return Err("webinspector target stream closed before ready".into()),
                Err(_) => break,
            }
        }
    }

    let doc = send_dom_cmd(
        client,
        app_id,
        page_id,
        sender_key,
        rx,
        &mut webkit_target_id,
        &mut next_outer_id,
        1,
        "DOM.getDocument",
        serde_json::json!({ "depth": 1 }),
    )
    .await?;

    let root = doc
        .get("result")
        .and_then(|r| r.get("root"))
        .ok_or_else(|| format!("DOM.getDocument returned no root: {doc}"))?;
    let node_id = root
        .get("nodeId")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| format!("DOM.getDocument root missing nodeId: {root}"))?;
    let doc_url = root
        .get("documentURL")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();

    let outer = send_dom_cmd(
        client,
        app_id,
        page_id,
        sender_key,
        rx,
        &mut webkit_target_id,
        &mut next_outer_id,
        2,
        "DOM.getOuterHTML",
        serde_json::json!({ "nodeId": node_id }),
    )
    .await?;
    let html = outer
        .get("result")
        .and_then(|r| r.get("outerHTML"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("DOM.getOuterHTML returned no outerHTML: {outer}"))?
        .to_string();
    Ok((doc_url, html))
}

#[allow(clippy::too_many_arguments)]
async fn send_dom_cmd(
    client: &WebInspectorClient,
    app_id: &str,
    page_id: u64,
    sender_key: &str,
    rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
    webkit_target_id: &mut Option<String>,
    next_outer_id: &mut u64,
    id: u64,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let inner = serde_json::json!({ "id": id, "method": method, "params": params }).to_string();
    let (wire, sent_outer_id) = match webkit_target_id.as_deref() {
        Some(tid) => {
            *next_outer_id += 1;
            let oid = *next_outer_id;
            (wrap_target_message(oid, tid, &inner), Some(oid))
        }
        None => (inner.into_bytes(), None),
    };
    client
        .send_json(app_id, page_id, sender_key, &wire)
        .await
        .map_err(|e| format!("{method} send: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(format!("{method} timed out"));
        };
        let bytes = tokio::time::timeout(remaining, rx.recv())
            .await
            .map_err(|_| format!("{method} timed out"))?
            .ok_or_else(|| format!("{method}: webinspector target closed"))?;
        match parse_target_frame(&bytes).map_err(|e| e.to_string())? {
            TargetFrame::TargetCreated {
                target_id,
                target_type,
                ..
            } if target_type == "page" && webkit_target_id.is_none() => {
                *webkit_target_id = Some(target_id);
            }
            TargetFrame::ProvisionalCommitted { new_target_id, .. } => {
                *webkit_target_id = Some(new_target_id);
            }
            TargetFrame::DispatchedMessage { message, .. } => {
                if message.get("id").and_then(serde_json::Value::as_u64) == Some(id) {
                    if let Some(err) = message.get("error") {
                        return Err(format!("{method} error: {err}"));
                    }
                    return Ok(message);
                }
            }
            TargetFrame::Direct(message) => {
                let msg_id = message.get("id").and_then(serde_json::Value::as_u64);
                if sent_outer_id.is_some() && msg_id == sent_outer_id {
                    if let Some(err) = message.get("error") {
                        return Err(format!("{method} target envelope error: {err}"));
                    }
                    continue;
                }
                if msg_id == Some(id) {
                    if let Some(err) = message.get("error") {
                        return Err(format!("{method} error: {err}"));
                    }
                    return Ok(message);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_one_element_with_a_position() {
        let tree = "Application, label: 'Camera'\n  \
             Button, {{10.0, 20.0}, {80.0, 40.0}}, identifier: 'PhotoCapture', label: 'Take Picture'\n  \
             Button, {{0.0, 0.0}, {1.0, 1.0}}, label: 'Twice'\n  \
             Button, {{5.0, 5.0}, {1.0, 1.0}}, label: 'Twice'\n  \
             StaticText, label: 'In a widget'";
        assert_eq!(find(tree, "PhotoCapture"), Ok((50.0, 40.0)));
        assert_eq!(find(tree, "Take Picture"), Ok((50.0, 40.0)));
        for text in ["Twice", "Take", "In a widget"] {
            assert!(find(tree, text).is_err(), "{text}");
        }
    }
}
