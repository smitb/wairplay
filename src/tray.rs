//! Tray mode (the default when wairplay runs without a command): a
//! StatusNotifierItem icon whose menu lists the AirPlay receivers on the
//! network. Each receiver has a submenu with direct actions — mirror the
//! screen, or use the receiver as a second display — since tray menus close
//! after every click.

use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Result, anyhow};
use ksni::TrayMethods;
use tokio::sync::{mpsc, oneshot};

use crate::control::{self, MirrorOptions};
use crate::discovery::Device;

const SCAN_EVERY: Duration = Duration::from_secs(30);
const SCAN_FOR: Duration = Duration::from_secs(4);

#[derive(Clone, Debug)]
struct Receiver {
    key: String,
    name: String,
    paired: bool,
}

#[derive(Clone, Debug, PartialEq)]
enum Phase {
    Idle,
    Pairing(String),
    Starting(String),
    Sharing(String),
    Stopping,
}

#[derive(Clone, Debug)]
struct View {
    receivers: Vec<Receiver>,
    /// Receiver being shared to (or started/paired), and whether as a second display.
    active: Option<(String, bool)>,
    phase: Phase,
    scanning: bool,
    audio: bool,
}

/// What to do with a receiver.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Mode {
    extend: bool,
}

enum Cmd {
    /// Mirror (extend = false) or extend to a receiver; pairs first if needed.
    Start(String, Mode),
    /// Start without pairing (receivers that don't require it).
    StartUnpaired(String, Mode),
    Pair(String),
    Stop,
    Rescan,
    SetAudio(bool),
    Quit,
    // Internal events.
    ForceQuit,
    Scanned(Result<Vec<Device>>),
    Started(String, String),
    Finished(String, Result<()>),
    Paired(String, bool, Option<Mode>),
}

struct Tray {
    view: View,
    tx: mpsc::UnboundedSender<Cmd>,
}

impl Tray {
    fn send(&self, c: Cmd) {
        let _ = self.tx.send(c);
    }
}

impl ksni::Tray for Tray {
    fn id(&self) -> String {
        "wairplay".into()
    }

    fn title(&self) -> String {
        "wairplay".into()
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::Hardware
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        let on = matches!(self.view.phase, Phase::Sharing(_));
        [22, 32, 48, 64].into_iter().map(|s| icon(s, on)).collect()
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip { title: status_text(&self.view), ..Default::default() }
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::*;
        let v = &self.view;
        let busy = !matches!(v.phase, Phase::Idle | Phase::Sharing(_));
        let live = matches!(v.phase, Phase::Starting(_) | Phase::Sharing(_));
        let mut items: Vec<ksni::MenuItem<Self>> =
            vec![StandardItem { label: status_text(v), enabled: false, ..Default::default() }.into(), MenuItem::Separator];

        if v.receivers.is_empty() {
            let label = if v.scanning { "Looking for receivers…" } else { "No AirPlay receivers found" };
            items.push(StandardItem { label: label.into(), enabled: false, ..Default::default() }.into());
        }
        for r in &v.receivers {
            let current = v.active.as_ref().filter(|(k, _)| live && *k == r.key).map(|(_, extend)| *extend);
            let action = |label: &str, extend: bool| -> ksni::MenuItem<Self> {
                let key = r.key.clone();
                CheckmarkItem {
                    label: label.into(),
                    checked: current == Some(extend),
                    enabled: !busy,
                    activate: Box::new(move |t: &mut Self| t.send(Cmd::Start(key.clone(), Mode { extend }))),
                    ..Default::default()
                }
                .into()
            };
            let mut sub = vec![action("Mirror screen", false), action("Use as second display", true), MenuItem::Separator];
            if !r.paired {
                let key = r.key.clone();
                sub.push(
                    StandardItem {
                        label: "Mirror without pairing".into(),
                        enabled: !busy,
                        activate: Box::new(move |t: &mut Self| t.send(Cmd::StartUnpaired(key.clone(), Mode { extend: false }))),
                        ..Default::default()
                    }
                    .into(),
                );
            }
            let key = r.key.clone();
            sub.push(
                StandardItem {
                    label: if r.paired { "Pair again…" } else { "Pair…" }.into(),
                    enabled: !busy && current.is_none(),
                    activate: Box::new(move |t: &mut Self| t.send(Cmd::Pair(key.clone()))),
                    ..Default::default()
                }
                .into(),
            );
            let label = match current {
                Some(false) => format!("{} — mirroring", r.name),
                Some(true) => format!("{} — second display", r.name),
                None if !r.paired => format!("{} (not paired)", r.name),
                None => r.name.clone(),
            };
            items.push(SubMenu { label, submenu: sub, ..Default::default() }.into());
        }

        items.push(MenuItem::Separator);
        items.push(
            StandardItem {
                label: "Stop sharing".into(),
                enabled: live,
                activate: Box::new(|t: &mut Self| t.send(Cmd::Stop)),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            CheckmarkItem {
                label: "Send audio".into(),
                checked: v.audio,
                activate: Box::new(|t: &mut Self| {
                    t.view.audio = !t.view.audio;
                    t.send(Cmd::SetAudio(t.view.audio));
                }),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            StandardItem {
                label: "Look for receivers again".into(),
                enabled: !v.scanning,
                activate: Box::new(|t: &mut Self| t.send(Cmd::Rescan)),
                ..Default::default()
            }
            .into(),
        );
        items.push(MenuItem::Separator);
        items.push(
            StandardItem {
                label: "Quit".into(),
                activate: Box::new(|t: &mut Self| t.send(Cmd::Quit)),
                ..Default::default()
            }
            .into(),
        );
        items
    }
}

fn status_text(v: &View) -> String {
    match &v.phase {
        Phase::Idle => "Not sharing".into(),
        Phase::Pairing(n) => format!("Pairing with {n}…"),
        Phase::Starting(n) => format!("Connecting to {n}…"),
        Phase::Sharing(n) if v.active.as_ref().is_some_and(|(_, e)| *e) => format!("{n} is a second display"),
        Phase::Sharing(n) => format!("Mirroring to {n}"),
        Phase::Stopping => "Stopping…".into(),
    }
}

/// Monitor-on-a-stand icon, ARGB32 big-endian; filled blue while sharing.
fn icon(size: i32, on: bool) -> ksni::Icon {
    let s = size as f32;
    let mut data = Vec::with_capacity((size * size * 4) as usize);
    let line: [u8; 4] = [0xff, 0xde, 0xdd, 0xda];
    let fill: [u8; 4] = [0xff, 0x35, 0x84, 0xe4];
    let t = (s / 11.0).max(2.0);
    for y in 0..size {
        for x in 0..size {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            let (l, r, top, bot) = (s * 0.06, s * 0.94, s * 0.14, s * 0.70);
            let in_screen = fx >= l && fx <= r && fy >= top && fy <= bot;
            let in_inner = fx >= l + t && fx <= r - t && fy >= top + t && fy <= bot - t;
            // Stand: a triangle under the screen.
            let cx = s / 2.0;
            let in_stand = fy > bot && fy <= s * 0.92 && (fx - cx).abs() <= (fy - bot) * 0.9;
            let px = if in_screen && !in_inner || in_stand {
                line
            } else if in_inner && on {
                fill
            } else {
                [0, 0, 0, 0]
            };
            data.extend_from_slice(&px);
        }
    }
    ksni::Icon { width: size, height: size, data }
}

fn notify(body: impl Into<String>) {
    let body = body.into();
    tokio::task::spawn_blocking(move || {
        if let Err(e) = notify_rust::Notification::new().appname("wairplay").summary("wairplay").body(&body).icon("video-display").show() {
            tracing::debug!("notification: {e}");
        }
    });
}

struct Running {
    key: String,
    mode: Mode,
    stop: Option<oneshot::Sender<()>>,
}

struct State {
    view: View,
    devices: HashMap<String, Device>,
    running: Option<Running>,
    /// Session to start once the current one has ended.
    next: Option<(String, Mode)>,
    opts: MirrorOptions,
    tx: mpsc::UnboundedSender<Cmd>,
}

/// Run the tray until the user quits.
pub async fn run(opts: MirrorOptions) -> Result<()> {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let view = View { receivers: Vec::new(), active: None, phase: Phase::Idle, scanning: false, audio: opts.audio };
    let handle = Tray { view: view.clone(), tx: tx.clone() }.spawn().await.map_err(|e| {
        anyhow!(
            "no system tray available ({e}). On GNOME, enable the \"AppIndicator and KStatusNotifierItem Support\" \
             extension, or use the command line (`wairplay --help`)."
        )
    })?;

    let mut st = State { view, devices: HashMap::new(), running: None, next: None, opts, tx };
    let mut quitting = false;
    let mut scan_tick = tokio::time::interval(SCAN_EVERY);

    loop {
        let cmd = tokio::select! {
            _ = scan_tick.tick() => Cmd::Rescan,
            c = rx.recv() => match c { Some(c) => c, None => break },
            _ = tokio::signal::ctrl_c() => Cmd::Quit,
        };
        match cmd {
            Cmd::Rescan => {
                if !st.view.scanning {
                    st.view.scanning = true;
                    let tx = st.tx.clone();
                    tokio::spawn(async move {
                        let _ = tx.send(Cmd::Scanned(control::browse(SCAN_FOR).await));
                    });
                }
            }
            Cmd::Scanned(r) => {
                st.view.scanning = false;
                match r {
                    Ok(found) => {
                        // Keep the receiver we're using even if this scan missed it.
                        let keep = st.view.active.as_ref().map(|(k, _)| k.clone());
                        st.devices.retain(|k, _| keep.as_deref() == Some(k.as_str()));
                        for d in found {
                            st.devices.insert(control::device_key(&d), d);
                        }
                    }
                    Err(e) => tracing::warn!("browsing: {e:#}"),
                }
                st.view.receivers = receivers(&st.devices);
            }
            Cmd::Start(key, mode) => {
                let same = st.running.as_ref().is_some_and(|r| r.key == key && r.mode == mode);
                if same {
                    st.stop();
                } else if st.devices.get(&key).is_some_and(control::is_paired) {
                    st.start_or_queue(&key, mode);
                } else {
                    st.pair(&key, Some(mode));
                }
            }
            Cmd::StartUnpaired(key, mode) => st.start_or_queue(&key, mode),
            Cmd::Pair(key) => st.pair(&key, None),
            Cmd::Paired(key, ok, then) => {
                st.view.receivers = receivers(&st.devices);
                st.view.phase = Phase::Idle;
                st.view.active = None;
                if let (true, Some(mode)) = (ok, then) {
                    st.start_or_queue(&key, mode);
                }
            }
            Cmd::Stop => st.stop(),
            Cmd::SetAudio(on) => {
                st.opts.audio = on;
                st.view.audio = on;
            }
            Cmd::Started(key, protocol) => {
                if let Some(r) = st.running.as_ref().filter(|r| r.key == key) {
                    let name = name_of(&st.devices, &key);
                    tracing::info!("sharing to {name} ({protocol} mode, extend={})", r.mode.extend);
                    notify(if r.mode.extend {
                        format!("{name} is now a second display; arrange it in Settings → Displays")
                    } else {
                        format!("Mirroring your screen to {name}")
                    });
                    st.view.phase = Phase::Sharing(name);
                }
            }
            Cmd::Finished(key, result) => {
                if st.running.as_ref().is_some_and(|r| r.key == key) {
                    let name = name_of(&st.devices, &key);
                    let user_stopped = st.running.as_ref().is_some_and(|r| r.stop.is_none());
                    st.running = None;
                    st.view.active = None;
                    st.view.phase = Phase::Idle;
                    match result {
                        Err(e) => {
                            tracing::warn!("sharing to {name} ended: {e:#}");
                            notify(format!("Stopped sharing to {name}: {e:#}"));
                        }
                        Ok(()) if !user_stopped => notify(format!("Stopped sharing to {name}")),
                        Ok(()) => {}
                    }
                    if quitting {
                        break;
                    }
                    if let Some((k, mode)) = st.next.take() {
                        st.start_or_queue(&k, mode);
                    }
                }
            }
            Cmd::ForceQuit => break,
            Cmd::Quit => {
                quitting = true;
                st.next = None;
                if st.running.is_none() {
                    break;
                }
                st.stop();
                let tx = st.tx.clone();
                // Don't hang on exit if the receiver doesn't answer.
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    let _ = tx.send(Cmd::ForceQuit);
                });
            }
        }
        let v = st.view.clone();
        handle.update(move |t: &mut Tray| t.view = v).await;
    }
    handle.shutdown().await;
    Ok(())
}

fn receivers(devices: &HashMap<String, Device>) -> Vec<Receiver> {
    let mut v: Vec<Receiver> = devices
        .iter()
        .map(|(k, d)| Receiver { key: k.clone(), name: d.name.clone(), paired: control::is_paired(d) })
        .collect();
    v.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    v
}

fn name_of(devices: &HashMap<String, Device>, key: &str) -> String {
    devices.get(key).map(|d| d.name.clone()).unwrap_or_else(|| key.to_string())
}

impl State {
    fn stop(&mut self) {
        if let Some(r) = self.running.as_mut()
            && let Some(s) = r.stop.take()
        {
            let _ = s.send(());
            self.view.phase = Phase::Stopping;
        }
    }

    fn start_or_queue(&mut self, key: &str, mode: Mode) {
        if self.running.is_some() {
            // Switch receiver or mode: stop the current session, start this one after.
            self.next = Some((key.to_string(), mode));
            self.stop();
            return;
        }
        let Some(dev) = self.devices.get(key).cloned() else { return };
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        self.running = Some(Running { key: key.to_string(), mode, stop: Some(stop_tx) });
        self.view.active = Some((key.to_string(), mode.extend));
        self.view.phase = Phase::Starting(dev.name.clone());
        let opts = MirrorOptions { extend: mode.extend, ..self.opts.clone() };
        let (tx, key) = (self.tx.clone(), key.to_string());
        tokio::spawn(async move {
            let started = {
                let (tx, key) = (tx.clone(), key.clone());
                move |protocol: &str| {
                    let _ = tx.send(Cmd::Started(key, protocol.to_string()));
                }
            };
            let stop = async {
                let _ = stop_rx.await;
            };
            let r = control::mirror(&dev, &opts, stop, started).await;
            let _ = tx.send(Cmd::Finished(key, r));
        });
    }

    /// Open the pairing window (a child process) for `key`; afterwards start
    /// `then` if pairing succeeded.
    fn pair(&mut self, key: &str, then: Option<Mode>) {
        let Some(dev) = self.devices.get(key).cloned() else { return };
        let Some(addr) = dev.addr() else { return };
        self.view.active = Some((key.to_string(), false));
        self.view.phase = Phase::Pairing(dev.name.clone());
        let (tx, key) = (self.tx.clone(), key.to_string());
        tokio::spawn(async move {
            let ok = match std::env::current_exe() {
                Ok(exe) => tokio::process::Command::new(exe)
                    .args(["pair-dialog", "--name", &dev.name, "--id", &key, "--port", &dev.port.to_string(), &addr.to_string()])
                    .status()
                    .await
                    .map(|s| s.success())
                    .unwrap_or_else(|e| {
                        tracing::warn!("starting the pairing window: {e}");
                        false
                    }),
                Err(e) => {
                    tracing::warn!("locating wairplay: {e}");
                    false
                }
            };
            let _ = tx.send(Cmd::Paired(key, ok, then));
        });
    }
}
