//! Pure tray/window state machine mirroring `tray_windows.go` and the tray
//! parts of `app_windows.go`: left click shows the window, closing the window
//! hides it in the tray, right click builds a fresh menu from the current
//! engine/autostart state (Open / Start|Stop proxy / Start with Windows /
//! Exit) and acts on the state captured when the menu was built.

pub const MENU_OPEN: u32 = 1;
pub const MENU_TOGGLE: u32 = 2;
pub const MENU_AUTOSTART: u32 = 3;
pub const MENU_EXIT: u32 = 4;

pub const LABEL_OPEN: &str = "Open";
pub const LABEL_START_PROXY: &str = "Start proxy";
pub const LABEL_STOP_PROXY: &str = "Stop proxy";
pub const LABEL_AUTOSTART: &str = "Start with Windows";
pub const LABEL_EXIT: &str = "Exit";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrayMenuId {
    Open,
    ToggleProxy,
    Autostart,
    Exit,
}

impl TrayMenuId {
    pub fn from_raw(id: u32) -> Option<Self> {
        match id {
            MENU_OPEN => Some(TrayMenuId::Open),
            MENU_TOGGLE => Some(TrayMenuId::ToggleProxy),
            MENU_AUTOSTART => Some(TrayMenuId::Autostart),
            MENU_EXIT => Some(TrayMenuId::Exit),
            _ => None,
        }
    }

    pub fn raw(self) -> u32 {
        match self {
            TrayMenuId::Open => MENU_OPEN,
            TrayMenuId::ToggleProxy => MENU_TOGGLE,
            TrayMenuId::Autostart => MENU_AUTOSTART,
            TrayMenuId::Exit => MENU_EXIT,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayMenuItem {
    pub id: TrayMenuId,
    pub label: &'static str,
    pub checked: bool,
}

/// A menu snapshot built at popup time; `select` acts on these captured
/// `running`/`autostart` values, like Go's `trayMenu` closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayMenu {
    pub items: Vec<TrayMenuItem>,
    pub running: bool,
    pub autostart: bool,
}

impl TrayMenu {
    pub fn item(&self, id: TrayMenuId) -> Option<&TrayMenuItem> {
        self.items.iter().find(|item| item.id == id)
    }
}

/// Side effects requested by the state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayCommand {
    /// Show, restore and focus the main window.
    ShowWindow,
    /// Hide the main window (WM_CLOSE keeps the app running in the tray).
    HideWindow,
    /// Tray "Start proxy": `startByUser` (writes the autoconnect marker,
    /// MessageBox on failure).
    StartEngine,
    /// Tray "Stop proxy": `stopByUser` (removes the autoconnect marker).
    StopEngine,
    /// Tray "Start with Windows": `setAutostart(on)` (MessageBox on failure).
    SetAutostart { on: bool },
    /// Tray "Exit": `core.stop()`, remove the tray icon, destroy the window.
    Exit,
}

/// Startup behaviour of the native window (`run()` in app_windows.go).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartupPlan {
    pub start_in_tray: bool,
    pub show_window: bool,
    /// `-tray` + autoconnect marker: wait for the network (up to 12 x 5 s),
    /// then `startByUser` and show its error in a MessageBox.
    pub autoconnect: bool,
}

/// Go's startup branch: without `-tray` the window is shown and no
/// autoconnect runs (even if the marker exists); with `-tray` the window stays
/// hidden and the marker triggers the delayed reconnect.
pub fn startup_plan(start_in_tray: bool, marker_exists: bool) -> StartupPlan {
    StartupPlan {
        start_in_tray,
        show_window: !start_in_tray,
        autoconnect: start_in_tray && marker_exists,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayState {
    pub running: bool,
    pub autostart: bool,
    pub window_visible: bool,
    pub exited: bool,
}

impl TrayState {
    pub fn new(start_in_tray: bool) -> Self {
        Self {
            running: false,
            autostart: false,
            window_visible: !start_in_tray,
            exited: false,
        }
    }

    pub fn set_running(&mut self, running: bool) {
        self.running = running;
    }

    pub fn set_autostart(&mut self, on: bool) {
        self.autostart = on;
    }

    /// Builds the menu Go's `trayMenu` creates on every right click.
    pub fn menu(&self) -> TrayMenu {
        let toggle = if self.running {
            LABEL_STOP_PROXY
        } else {
            LABEL_START_PROXY
        };
        TrayMenu {
            items: vec![
                TrayMenuItem {
                    id: TrayMenuId::Open,
                    label: LABEL_OPEN,
                    checked: false,
                },
                TrayMenuItem {
                    id: TrayMenuId::ToggleProxy,
                    label: toggle,
                    checked: false,
                },
                TrayMenuItem {
                    id: TrayMenuId::Autostart,
                    label: LABEL_AUTOSTART,
                    checked: self.autostart,
                },
                TrayMenuItem {
                    id: TrayMenuId::Exit,
                    label: LABEL_EXIT,
                    checked: false,
                },
            ],
            running: self.running,
            autostart: self.autostart,
        }
    }

    /// Left button up on the tray icon (`WM_LBUTTONUP` -> `showMainWindow`).
    pub fn on_left_click(&mut self) -> Vec<TrayCommand> {
        if self.exited {
            return Vec::new();
        }
        self.window_visible = true;
        vec![TrayCommand::ShowWindow]
    }

    /// `WM_CLOSE`: hide to tray, never quit.
    pub fn on_close_requested(&mut self) -> Vec<TrayCommand> {
        if self.exited {
            return Vec::new();
        }
        self.window_visible = false;
        vec![TrayCommand::HideWindow]
    }

    /// A menu item was chosen from `menu` (the popup snapshot).
    pub fn select(&mut self, menu: &TrayMenu, id: TrayMenuId) -> Vec<TrayCommand> {
        if self.exited {
            return Vec::new();
        }
        match id {
            TrayMenuId::Open => {
                self.window_visible = true;
                vec![TrayCommand::ShowWindow]
            }
            TrayMenuId::ToggleProxy => {
                // Go decides from the `running` captured when the menu opened.
                if menu.running {
                    self.running = false;
                    vec![TrayCommand::StopEngine]
                } else {
                    self.running = true;
                    vec![TrayCommand::StartEngine]
                }
            }
            TrayMenuId::Autostart => {
                let on = !menu.autostart;
                self.autostart = on;
                vec![TrayCommand::SetAutostart { on }]
            }
            TrayMenuId::Exit => {
                self.exited = true;
                vec![TrayCommand::Exit]
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(menu: &TrayMenu) -> Vec<(&'static str, bool)> {
        menu.items.iter().map(|i| (i.label, i.checked)).collect()
    }

    #[test]
    fn menu_ids_match_go_constants() {
        assert_eq!(TrayMenuId::Open.raw(), 1);
        assert_eq!(TrayMenuId::ToggleProxy.raw(), 2);
        assert_eq!(TrayMenuId::Autostart.raw(), 3);
        assert_eq!(TrayMenuId::Exit.raw(), 4);
        for raw in 1..=4 {
            assert_eq!(TrayMenuId::from_raw(raw).unwrap().raw(), raw);
        }
        assert_eq!(TrayMenuId::from_raw(0), None);
        assert_eq!(TrayMenuId::from_raw(5), None);
    }

    #[test]
    fn menu_reflects_running_and_autostart_state() {
        let mut st = TrayState::new(false);
        assert_eq!(
            labels(&st.menu()),
            vec![
                ("Open", false),
                ("Start proxy", false),
                ("Start with Windows", false),
                ("Exit", false),
            ]
        );

        st.set_running(true);
        st.set_autostart(true);
        let menu = st.menu();
        assert_eq!(
            labels(&menu),
            vec![
                ("Open", false),
                ("Stop proxy", false),
                ("Start with Windows", true),
                ("Exit", false),
            ]
        );
        assert_eq!(
            menu.items.iter().map(|i| i.id).collect::<Vec<_>>(),
            vec![
                TrayMenuId::Open,
                TrayMenuId::ToggleProxy,
                TrayMenuId::Autostart,
                TrayMenuId::Exit,
            ]
        );
        assert!(menu.item(TrayMenuId::Autostart).unwrap().checked);
    }

    #[test]
    fn startup_plan_matches_go_tray_branch() {
        // Normal start: window shown, no autoconnect even with marker.
        assert_eq!(
            startup_plan(false, true),
            StartupPlan {
                start_in_tray: false,
                show_window: true,
                autoconnect: false
            }
        );
        assert_eq!(
            startup_plan(false, false),
            StartupPlan {
                start_in_tray: false,
                show_window: true,
                autoconnect: false
            }
        );
        // -tray without marker: hidden, no autoconnect.
        assert_eq!(
            startup_plan(true, false),
            StartupPlan {
                start_in_tray: true,
                show_window: false,
                autoconnect: false
            }
        );
        // -tray with marker: hidden + delayed reconnect.
        assert_eq!(
            startup_plan(true, true),
            StartupPlan {
                start_in_tray: true,
                show_window: false,
                autoconnect: true
            }
        );
    }

    #[test]
    fn close_hides_to_tray_and_left_click_reopens() {
        let mut st = TrayState::new(false);
        assert!(st.window_visible);
        assert_eq!(st.on_close_requested(), vec![TrayCommand::HideWindow]);
        assert!(!st.window_visible);
        assert!(!st.exited);
        // A second close while hidden still asks to hide and never exits.
        assert_eq!(st.on_close_requested(), vec![TrayCommand::HideWindow]);
        assert_eq!(st.on_left_click(), vec![TrayCommand::ShowWindow]);
        assert!(st.window_visible);
    }

    #[test]
    fn tray_start_hidden_until_clicked_or_menu_open() {
        let mut st = TrayState::new(true);
        assert!(!st.window_visible);
        let menu = st.menu();
        assert_eq!(
            st.select(&menu, TrayMenuId::Open),
            vec![TrayCommand::ShowWindow]
        );
        assert!(st.window_visible);
    }

    #[test]
    fn toggle_proxy_starts_then_stops_and_flips_label() {
        let mut st = TrayState::new(true);
        let menu = st.menu();
        assert_eq!(
            menu.item(TrayMenuId::ToggleProxy).unwrap().label,
            "Start proxy"
        );
        assert_eq!(
            st.select(&menu, TrayMenuId::ToggleProxy),
            vec![TrayCommand::StartEngine]
        );
        assert!(st.running);
        let menu = st.menu();
        assert_eq!(
            menu.item(TrayMenuId::ToggleProxy).unwrap().label,
            "Stop proxy"
        );
        assert_eq!(
            st.select(&menu, TrayMenuId::ToggleProxy),
            vec![TrayCommand::StopEngine]
        );
        assert!(!st.running);
    }

    #[test]
    fn toggle_uses_running_snapshot_captured_when_menu_opened() {
        // Menu was opened while the engine was stopped; the engine then got
        // started from the WebUI before the click arrived. Go still runs
        // startByUser because the closure captured `running` at menu build.
        let mut st = TrayState::new(false);
        let stale_menu = st.menu();
        st.set_running(true);
        assert_eq!(
            st.select(&stale_menu, TrayMenuId::ToggleProxy),
            vec![TrayCommand::StartEngine]
        );
        assert!(st.running);

        // Conversely a menu opened while running still stops the engine.
        let running_menu = st.menu();
        st.set_running(false);
        assert_eq!(
            st.select(&running_menu, TrayMenuId::ToggleProxy),
            vec![TrayCommand::StopEngine]
        );
        assert!(!st.running);
    }

    #[test]
    fn autostart_toggles_from_menu_snapshot() {
        let mut st = TrayState::new(false);
        let menu = st.menu();
        assert_eq!(
            st.select(&menu, TrayMenuId::Autostart),
            vec![TrayCommand::SetAutostart { on: true }]
        );
        assert!(st.autostart);
        let menu = st.menu();
        assert!(menu.item(TrayMenuId::Autostart).unwrap().checked);
        assert_eq!(
            st.select(&menu, TrayMenuId::Autostart),
            vec![TrayCommand::SetAutostart { on: false }]
        );
        assert!(!st.autostart);

        // Snapshot semantics: menu built unchecked toggles to on.
        let mut st = TrayState::new(false);
        let menu = st.menu();
        st.set_autostart(true);
        assert_eq!(
            st.select(&menu, TrayMenuId::Autostart),
            vec![TrayCommand::SetAutostart { on: true }]
        );
    }

    #[test]
    fn exit_command_is_terminal() {
        let mut st = TrayState::new(false);
        let menu = st.menu();
        assert_eq!(st.select(&menu, TrayMenuId::Exit), vec![TrayCommand::Exit]);
        assert!(st.exited);
        // Nothing else happens after exit.
        assert!(st.on_close_requested().is_empty());
        assert!(st.on_left_click().is_empty());
        let menu = st.menu();
        assert!(st.select(&menu, TrayMenuId::ToggleProxy).is_empty());
        assert!(st.window_visible); // state untouched by ignored events
    }

    #[test]
    fn open_menu_item_shows_window() {
        let mut st = TrayState::new(true);
        assert!(!st.window_visible);
        let menu = st.menu();
        assert_eq!(
            st.select(&menu, TrayMenuId::Open),
            vec![TrayCommand::ShowWindow]
        );
        assert!(st.window_visible);
    }
}
