//! Small window for pairing: asks the receiver to show a PIN and lets the user
//! type it in. Runs as its own process (`wairplay pair-dialog …`), started by
//! the tray, because a process can open only one GUI event loop.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use eframe::egui;
use tokio::sync::mpsc;

use crate::control;
use crate::discovery::Device;

#[derive(Clone)]
enum Stage {
    Connecting,
    EnterPin,
    Pairing,
    Done(Instant),
    Failed(String),
}

struct Shared {
    stage: Mutex<Stage>,
    ctx: egui::Context,
}

impl Shared {
    fn set(&self, s: Stage) {
        *self.stage.lock().unwrap() = s;
        self.ctx.request_repaint();
    }
}

struct PairApp {
    dev: Device,
    shared: Arc<Shared>,
    pin_tx: mpsc::UnboundedSender<String>,
    result: Arc<Mutex<bool>>,
    pin: String,
    focused: bool,
}

/// Show the dialog; returns whether pairing succeeded. Must be called from
/// within a multi-threaded tokio runtime (the network side runs on it).
pub fn run(dev: Device) -> Result<bool> {
    let title = format!("Pair with {}", dev.name);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(title.clone())
            .with_app_id("wairplay")
            .with_inner_size([360.0, 170.0])
            .with_resizable(false),
        ..Default::default()
    };
    let result: Arc<Mutex<bool>> = Arc::default();
    let out = result.clone();
    eframe::run_native(
        &title,
        options,
        Box::new(move |cc| {
            let shared = Arc::new(Shared { stage: Mutex::new(Stage::Connecting), ctx: cc.egui_ctx.clone() });
            let pin_tx = spawn_worker(dev.clone(), shared.clone(), out.clone());
            Ok(Box::new(PairApp { dev, shared, pin_tx, result: out, pin: String::new(), focused: false }))
        }),
    )
    .map_err(|e| anyhow!("pairing window: {e}"))?;
    Ok(*result.lock().unwrap())
}

/// Network side: request a PIN, wait for it, pair.
fn spawn_worker(dev: Device, shared: Arc<Shared>, result: Arc<Mutex<bool>>) -> mpsc::UnboundedSender<String> {
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move {
        shared.set(Stage::Connecting);
        let mut conn = match control::begin_pairing(&dev).await {
            Ok(c) => c,
            Err(e) => return shared.set(Stage::Failed(format!("{e:#}"))),
        };
        shared.set(Stage::EnterPin);
        let Some(pin) = rx.recv().await else { return };
        shared.set(Stage::Pairing);
        match control::finish_pairing(&mut conn, &dev, &pin).await {
            Ok(()) => {
                *result.lock().unwrap() = true;
                shared.set(Stage::Done(Instant::now()));
            }
            Err(e) => shared.set(Stage::Failed(format!("{e:#}"))),
        }
    });
    tx
}

impl eframe::App for PairApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let stage = self.shared.stage.lock().unwrap().clone();
        let ctx = ui.ctx().clone();
        egui::CentralPanel::default().show(ui, |ui| {
            ui.add_space(8.0);
            match stage {
                Stage::Connecting => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(format!("Asking {} for a PIN…", self.dev.name));
                    });
                }
                Stage::EnterPin => {
                    ui.label(format!("Enter the PIN shown on {}:", self.dev.name));
                    ui.add_space(6.0);
                    let mut submit = false;
                    ui.horizontal(|ui| {
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut self.pin)
                                .hint_text("0000")
                                .desired_width(90.0)
                                .font(egui::TextStyle::Heading),
                        );
                        if !self.focused {
                            r.request_focus();
                            self.focused = true;
                        }
                        submit |= r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        submit |= ui.button("Pair").clicked();
                    });
                    self.pin.retain(|c| c.is_ascii_digit());
                    if submit && !self.pin.is_empty() {
                        let _ = self.pin_tx.send(self.pin.clone());
                    }
                }
                Stage::Pairing => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Pairing…");
                    });
                }
                Stage::Done(at) => {
                    ui.label(format!("Paired with {}. You can now mirror to it from the tray.", self.dev.name));
                    if at.elapsed() > Duration::from_millis(1500) {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    } else {
                        ctx.request_repaint_after(Duration::from_millis(200));
                    }
                }
                Stage::Failed(e) => {
                    ui.colored_label(ui.visuals().error_fg_color, "Pairing failed:");
                    ui.label(e);
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("Try again").clicked() {
                            self.pin.clear();
                            self.focused = false;
                            self.pin_tx = spawn_worker(self.dev.clone(), self.shared.clone(), self.result.clone());
                        }
                        if ui.button("Close").clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    });
                }
            }
        });
    }
}
