//! Meme Watcher menu-bar app (macOS). Build: `cargo build --release --features tray --bin meme-watcher-tray`.
//!
//! A status item with its own template icon (an eye, see assets/) whose menu is built from the watcher's local
//! status endpoint (127.0.0.1 only). The app starts the watcher core as a child process (`meme-watcher run`, the
//! binary next to this one) unless a watcher already answers on the status port, and stops it on Quit.
//! It is passive: it never touches the official 6529 validator, its menu-bar app, LaunchAgent or data folder.
//! All logic that does not need AppKit is in `meme_node::watcher_tray` and unit-tested there.
//!
//! Environment: `MEME_WATCHER_PORT` (default 6540), `MEME_WATCHER_BIN` (path of the core binary),
//! `MEME_WATCHER_ARGS` (arguments after `run`; overrides `~/.meme-watcher/config.json`, which holds the socks address, peers file and update-check hours and is read on every start; without either the default is `--auto-check-hours 6`: the core checks for a signed update every 6 h and only records it, never installs), `MEME_WATCHER_UPDATE_ARGS` (default `update --check`), `MEME_WATCHER_INSTALL_ARGS` (default `update`). The core is a child process, so `MEME_WATCHER_RELEASE_REPO` (owner/name) in this environment reaches its update checks.

#[cfg(all(feature = "tray", target_os = "macos"))]
mod mac {
    use meme_node::watcher_tray::*;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tao::event::{Event, StartCause};
    use tao::event_loop::{ControlFlow, EventLoopBuilder};
    use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
    use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem as NativeItem, PredefinedMenuItem};
    use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

    enum Ev {
        Status(WatcherStatus),
        Menu(MenuEvent),
    }

    fn port() -> u16 {
        std::env::var("MEME_WATCHER_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(DEFAULT_PORT)
    }

    fn home() -> PathBuf {
        PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
    }

    fn core_bin() -> PathBuf {
        if let Some(p) = std::env::var_os("MEME_WATCHER_BIN") {
            return PathBuf::from(p);
        }
        std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join("meme-watcher"))).unwrap_or_else(|| PathBuf::from("meme-watcher"))
    }

    fn words(var: &str, default: &str) -> Vec<String> {
        std::env::var(var).unwrap_or_else(|_| default.to_string()).split_whitespace().map(str::to_string).collect()
    }

    fn spawn_core() -> Option<Child> {
        let log_dir = home().join("Library/Logs");
        let _ = std::fs::create_dir_all(&log_dir);
        let log = std::fs::OpenOptions::new().create(true).append(true).open(log_dir.join("meme-watcher.log")).ok()?;
        let err = log.try_clone().ok()?;
        Command::new(core_bin()).arg("run").args(meme_node::watcher_config::tray_args(std::env::var("MEME_WATCHER_ARGS").ok().as_deref(), &meme_node::watcher_config::WatcherConfig::load(&home().join(".meme-watcher")))).stdin(Stdio::null()).stdout(log).stderr(err).spawn().ok()
    }

    fn icon(kind: IconKind) -> Icon {
        let bytes: &[u8] = match kind {
            IconKind::Following => include_bytes!("../../assets/watcher-following.png"),
            IconKind::Synced => include_bytes!("../../assets/watcher-synced.png"),
            IconKind::Error => include_bytes!("../../assets/watcher-error.png"),
            IconKind::Update => include_bytes!("../../assets/watcher-update.png"),
        };
        let mut r = png::Decoder::new(bytes).read_info().expect("embedded png");
        let mut buf = vec![0; r.output_buffer_size()];
        let info = r.next_frame(&mut buf).expect("embedded png frame");
        Icon::from_rgba(buf[..info.buffer_size()].to_vec(), info.width, info.height).expect("icon")
    }

    fn native_menu(model: &[MenuItem]) -> Menu {
        let menu = Menu::new();
        for it in model {
            match it {
                MenuItem::Info(t) => {
                    let _ = menu.append(&NativeItem::new(t, false, None));
                }
                MenuItem::Action { action, label } => {
                    let _ = menu.append(&NativeItem::with_id(id_of(*action), label, true, None));
                }
                MenuItem::Toggle { action, label, checked } => {
                    let _ = menu.append(&CheckMenuItem::with_id(id_of(*action), label, true, *checked, None));
                }
                MenuItem::Separator => {
                    let _ = menu.append(&PredefinedMenuItem::separator());
                }
            }
        }
        menu
    }

    fn id_of(a: Action) -> &'static str {
        match a {
            Action::OpenDashboard => "open-dashboard",
            Action::CheckUpdates => "check-updates",
            Action::InstallUpdate => "install-update",
            Action::ToggleStartAtLogin => "start-at-login",
            Action::Quit => "quit",
        }
    }

    pub fn run() {
        let port = port();
        let child: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));
        let adopted = fetch_status_raw(port).is_ok();
        if !adopted {
            *child.lock().unwrap() = spawn_core();
        }

        let mut event_loop = EventLoopBuilder::<Ev>::with_user_event().build();
        event_loop.set_activation_policy(ActivationPolicy::Accessory); // no Dock icon
        let proxy = event_loop.create_proxy();
        let menu_proxy = proxy.clone();
        MenuEvent::set_event_handler(Some(move |e| {
            let _ = menu_proxy.send_event(Ev::Menu(e));
        }));

        // Poller + supervisor: status every 3 s; restart a core that exited (unless we adopted someone else's).
        {
            let child = child.clone();
            std::thread::spawn(move || loop {
                let st = fetch_status(port);
                if !adopted && st.state == WatchState::Offline {
                    let mut g = child.lock().unwrap();
                    let dead = match g.as_mut() {
                        Some(c) => c.try_wait().map(|s| s.is_some()).unwrap_or(true),
                        None => true,
                    };
                    if dead {
                        *g = spawn_core();
                    }
                }
                let _ = proxy.send_event(Ev::Status(st));
                std::thread::sleep(Duration::from_secs(3));
            });
        }

        let mut tray: Option<TrayIcon> = None;
        let mut status = WatcherStatus::offline();
        let program = std::env::current_exe().unwrap_or_default();

        event_loop.run(move |event, _, control_flow| {
            *control_flow = ControlFlow::Wait;
            let mut refresh = false;
            match event {
                Event::NewEvents(StartCause::Init) => {
                    tray = TrayIconBuilder::new()
                        .with_icon(icon(icon_for(&status)))
                        .with_icon_as_template(true)
                        .with_tooltip(tooltip(&status))
                        .with_menu(Box::new(native_menu(&build_menu(&status, start_at_login_enabled(&home())))))
                        .build()
                        .ok();
                }
                Event::UserEvent(Ev::Status(s)) => {
                    if s != status {
                        status = s;
                        refresh = true;
                    }
                }
                Event::UserEvent(Ev::Menu(m)) => match m.id.0.as_str() {
                    "open-dashboard" => {
                        let _ = Command::new("open").arg(dashboard_url(&status, port)).spawn();
                    }
                    "check-updates" => {
                        // Never silent: run the check, wait for it, and show the same plain sentence the page shows ("You're up to date (version X)." /
                        // "Couldn't check: ..."), read from update/status.json which the check writes on success and on failure. The menu keeps it as a line too.
                        std::thread::spawn(move || {
                            let since = meme_node::watcher_status::now_secs();
                            let (ran, output) = match Command::new(core_bin()).args(words("MEME_WATCHER_UPDATE_ARGS", "update --check")).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).output() {
                                Ok(o) => (o.status.success(), format!("{}\n{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))),
                                Err(e) => (false, format!("the check could not be started ({e})")),
                            };
                            let status = std::fs::read(home().join(".meme-watcher/update/status.json")).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
                            let text = update_check_notice(status.as_ref(), since, ran, &output);
                            let _ = Command::new("osascript").arg("-e").arg(notification_script(&text)).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
                        });
                    }
                    "install-update" => {
                        // `meme-watcher update` verifies the signature and swaps the binaries (and re-signs the app). Then the
                        // core is killed so the supervisor thread starts the new one; a core we adopted is not ours to restart.
                        let child = child.clone();
                        std::thread::spawn(move || {
                            let log = home().join("Library/Logs/meme-watcher.log");
                            let (o, e) = match std::fs::OpenOptions::new().create(true).append(true).open(&log).and_then(|f| f.try_clone().map(|g| (f, g))) {
                                Ok((f, g)) => (Stdio::from(f), Stdio::from(g)),
                                Err(_) => (Stdio::null(), Stdio::null()),
                            };
                            let ok = Command::new(core_bin()).args(words("MEME_WATCHER_INSTALL_ARGS", "update")).stdin(Stdio::null()).stdout(o).stderr(e).status().map(|s| s.success()).unwrap_or(false);
                            if ok {
                                if let Some(mut c) = child.lock().unwrap().take() {
                                    let _ = c.kill();
                                    let _ = c.wait();
                                }
                            }
                        });
                    }
                    "start-at-login" => {
                        let on = !start_at_login_enabled(&home());
                        let _ = set_start_at_login(&home(), &program, on);
                        refresh = true;
                    }
                    "quit" => {
                        if let Some(mut c) = child.lock().unwrap().take() {
                            let _ = c.kill();
                            let _ = c.wait();
                        }
                        tray = None;
                        *control_flow = ControlFlow::Exit;
                    }
                    _ => {}
                },
                _ => {}
            }
            if refresh {
                if let Some(t) = &tray {
                    let _ = t.set_icon_with_as_template(Some(icon(icon_for(&status))), true);
                    let _ = t.set_tooltip(Some(tooltip(&status)));
                    t.set_menu(Some(Box::new(native_menu(&build_menu(&status, start_at_login_enabled(&home()))))));
                }
            }
        });
    }
}

fn main() {
    #[cfg(all(feature = "tray", target_os = "macos"))]
    mac::run();
    #[cfg(not(all(feature = "tray", target_os = "macos")))]
    {
        eprintln!("meme-watcher-tray is a macOS menu-bar app; on this platform run `meme-watcher run` (headless, see docs/WATCHER-LINUX.md).");
        std::process::exit(2);
    }
}
