//! frustivpn-tray: menu bar / system tray client of `frustivpnd`. It holds no privileges and no
//! secrets: it shows the daemon's state and relays the daemon's password/OTP prompts.

mod client;
mod dialog;
mod icons;

use frustivpn_ipc::{Message, Request, State};
use icons::Kind;
use tao::event::{Event, StartCause};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{TrayIcon, TrayIconBuilder};

enum Ev {
    Daemon(Option<Message>),
    Menu(MenuId),
}

/// Menu and tooltip text stay short: long errors are cut.
fn short(s: &str) -> String {
    const MAX: usize = 40;
    if s.chars().count() <= MAX {
        return s.to_owned();
    }
    s.chars().take(MAX - 1).chain(['…']).collect()
}

fn view(state: &Option<State>) -> (Kind, String) {
    match state {
        None => (Kind::Offline, "Daemon not running".to_owned()),
        Some(State::Disconnected) => (Kind::Disconnected, "Disconnected".to_owned()),
        Some(State::Connecting(h)) => (Kind::Connecting, short(&format!("Connecting to {h}..."))),
        Some(State::Connected(h)) => (Kind::Connected, short(&format!("Connected to {h}"))),
        Some(State::Failed(m)) => (Kind::Disconnected, short(&format!("Failed: {m}"))),
    }
}

fn main() {
    let event_loop = EventLoopBuilder::<Ev>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let menu_proxy = proxy.clone();
    MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: MenuEvent| {
        let _ = menu_proxy.send_event(Ev::Menu(e.id.clone()));
    })));

    let client = client::Client::default();
    client.run(move |m| {
        let _ = proxy.send_event(Ev::Daemon(m));
    });

    let status = MenuItem::new("", false, None);
    let toggle = MenuItem::new("Connect", false, None);
    let quit = MenuItem::new("Quit", true, None);
    let menu = Menu::new();
    menu.append_items(&[&status, &PredefinedMenuItem::separator(), &toggle, &quit])
        .expect("menu");

    let mut tray: Option<TrayIcon> = None;
    // None: no daemon.
    let mut state: Option<State> = None;

    event_loop.run(move |event, _, flow| {
        *flow = ControlFlow::Wait;
        match event {
            // The tray icon must be created once the loop runs (macOS).
            Event::NewEvents(StartCause::Init) => {
                tray = Some(
                    TrayIconBuilder::new()
                        .with_menu(Box::new(menu.clone()))
                        .with_icon_templated(icons::icon(Kind::Offline))
                        .build()
                        .expect("tray icon"),
                );
            }
            Event::UserEvent(Ev::Daemon(None)) => state = None,
            Event::UserEvent(Ev::Daemon(Some(Message::State(s)))) => state = Some(s),
            Event::UserEvent(Ev::Daemon(Some(Message::Prompt { text, hidden }))) => {
                let c = client.clone();
                // A dialog blocks, so it must not run on the event loop.
                std::thread::spawn(move || {
                    c.send(&Request::Answer(
                        dialog::prompt(&text, hidden).unwrap_or_default(),
                    ));
                });
                return;
            }
            Event::UserEvent(Ev::Daemon(Some(Message::Refused(m)))) => {
                state = Some(State::Failed(m))
            }
            Event::UserEvent(Ev::Menu(id)) => {
                if id == *quit.id() {
                    // The tunnel belongs to the daemon and keeps running.
                    *flow = ControlFlow::Exit;
                } else if id == *toggle.id() {
                    client.send(&match state {
                        Some(State::Connecting(_) | State::Connected(_)) => Request::Disconnect,
                        _ => Request::Connect,
                    });
                }
                return;
            }
            _ => return,
        }
        let (kind, label) = view(&state);
        status.set_text(&label);
        let busy = matches!(state, Some(State::Connecting(_) | State::Connected(_)));
        toggle.set_text(if busy { "Disconnect" } else { "Connect" });
        toggle.set_enabled(state.is_some());
        if let Some(t) = &tray {
            let _ = t.set_icon_templated(Some(icons::icon(kind)));
            let _ = t.set_tooltip(Some(format!("frustivpn: {label}")));
        }
    });
}
