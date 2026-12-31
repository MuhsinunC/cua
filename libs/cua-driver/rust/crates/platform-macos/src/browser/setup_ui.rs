// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Exact macOS setup for Chrome's per-instance remote-debugging toggle.

use std::time::{Duration, Instant};
use std::{
    collections::{HashMap, HashSet},
    sync::{Mutex, OnceLock},
};

use core_foundation::base::{CFEqual, CFRelease, CFRetain, CFTypeRef};
use cua_driver_core::browser::{
    BrowserProduct, BrowserRefusal, BrowserRefusalCode, BrowserSetupDescriptor,
    EXISTING_PROFILE_SETUP_READY_TIMEOUT,
};
use cua_driver_core::security_prompt::PromptInput;

use crate::ax::bindings::{
    copy_binary_attr, copy_string_attr, element_screen_center, focused_element_of_pid,
    focused_window_id_of_pid, kAXErrorActionUnsupported, kAXErrorInvalidUIElement, kAXErrorSuccess,
    perform_action, set_bool_attr_true, set_string_attr, AXError, AXUIElementRef,
};
use crate::ax::tree::{
    walk_native_chrome_bounded, walk_tree, with_menus_collapsed, AXNode, TreeWalkResult,
    DEFAULT_MAX_ELEMENTS,
};
use crate::ax::WindowScope;
use crate::windows::WindowInfo;

fn field_equals(node: &AXNode, expected: &str) -> bool {
    [
        node.title.as_deref(),
        node.value.as_deref(),
        node.description.as_deref(),
        node.help.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|value| value.trim().eq_ignore_ascii_case(expected))
}

/// Whether a native tab's accessible name belongs to the page titled
/// `title`. Chromium names a tab after its page and can later append
/// ` - <status>` segments, such as a memory-usage readout, once the tab has
/// loaded. Those segments are appended asynchronously, so an exact-name
/// proof that passed at first stops matching a few seconds later (#4121).
/// Only that separator-delimited suffix is accepted, never a prefix or an
/// arbitrary substring.
fn tab_name_matches_title(node: &AXNode, title: &str) -> bool {
    let title = title.trim();
    if title.is_empty() {
        return false;
    }
    [
        node.title.as_deref(),
        node.value.as_deref(),
        node.description.as_deref(),
        node.help.as_deref(),
    ]
    .into_iter()
    .flatten()
    .map(str::trim)
    .any(|name| {
        name.eq_ignore_ascii_case(title)
            || name
                .get(..title.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(title))
                && name[title.len()..].starts_with(" - ")
    })
}

/// How long the omnibox may take to apply queued setup keystrokes.
const TYPED_URL_SETTLE_TIMEOUT: Duration = Duration::from_millis(1500);

/// Poll `read` until it returns exactly `expected` (trimmed, ASCII
/// case-insensitive) or `timeout` elapses. On timeout, returns the last value
/// observed so the refusal can say how far the field got.
fn await_exact_value(
    mut read: impl FnMut() -> Option<String>,
    expected: &str,
    timeout: Duration,
    poll: Duration,
) -> Result<(), Option<String>> {
    let deadline = Instant::now() + timeout;
    loop {
        let value = read();
        if value
            .as_deref()
            .is_some_and(|value| value.trim().eq_ignore_ascii_case(expected))
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(value);
        }
        std::thread::sleep(poll);
    }
}

fn has_action(node: &AXNode, action: &str) -> bool {
    node.actions.iter().any(|value| value == action)
}

fn release_actionable_nodes(nodes: &[AXNode]) {
    for node in nodes.iter().filter(|node| node.element_index.is_some()) {
        unsafe { CFRelease(node.element_ptr as CFTypeRef) };
    }
}

// Keep the first occurrence and its tree position for scoped child lookups.
fn distinct_elements<'a>(
    nodes: impl IntoIterator<Item = (usize, &'a AXNode)>,
    same_element: impl Fn(usize, usize) -> bool,
) -> Vec<(usize, &'a AXNode)> {
    let mut distinct: Vec<(usize, &AXNode)> = Vec::new();
    for (index, node) in nodes {
        // Only nodes with an element_index hold a retained AXUIElementRef; the
        // walker releases every other pointer, so comparing those (by CFEqual
        // or by address, which may be reused) is unsound. They stay distinct,
        // which keeps the ambiguity refusal fail-closed.
        if !distinct.iter().any(|(_, prior)| {
            prior.element_index.is_some()
                && node.element_index.is_some()
                && (prior.element_ptr == node.element_ptr
                    || same_element(prior.element_ptr, node.element_ptr))
        }) {
            distinct.push((index, node));
        }
    }
    distinct
}

fn unique_actionable(
    nodes: &[AXNode],
    role: &str,
    label: &str,
    action: &str,
) -> Result<Option<usize>, BrowserRefusal> {
    let matches = distinct_elements(
        nodes.iter().enumerate().filter(|(_, node)| {
            node.role == role && field_equals(node, label) && has_action(node, action)
        }),
        is_same_element,
    );
    match matches.as_slice() {
        [] => Ok(None),
        [(_, node)] => Ok(Some(node.element_ptr)),
        _ => Err(BrowserRefusal::new(
            BrowserRefusalCode::BrowserWrongTargetRefused,
            format!("multiple exact {role} controls matched {label:?}"),
        )),
    }
}

fn omnibox_reads_setup_url(nodes: &[AXNode], descriptor: &BrowserSetupDescriptor) -> bool {
    nodes.iter().any(|node| {
        node.role == "AXTextField"
            && field_equals(node, "Address and search bar")
            && node
                .value
                .as_deref()
                .is_some_and(|value| value.trim().eq_ignore_ascii_case(descriptor.setup_url))
    })
}

/// Walk the window's own controls only: no page content and no closed menus,
/// which can use up the element budget before the tab strip is reached.
fn walk_window_controls(pid: i32, window_id: u32) -> TreeWalkResult {
    with_menus_collapsed(true, || {
        walk_native_chrome_bounded(pid, window_id, DEFAULT_MAX_ELEMENTS)
    })
}

/// Whether the walk covered the whole window. A cut-off walk never proves that
/// a control is missing.
fn walk_is_complete(tree: &TreeWalkResult) -> bool {
    !tree.truncated && !tree.depth_truncated && tree.window_scope == Some(WindowScope::Matched)
}

fn initial_setup_tree(
    pid: i32,
    window_id: u32,
    descriptor: &BrowserSetupDescriptor,
) -> TreeWalkResult {
    let native = walk_window_controls(pid, window_id);
    if !omnibox_reads_setup_url(&native.nodes, descriptor) {
        return native;
    }
    release_actionable_nodes(&native.nodes);
    walk_tree(pid, Some(window_id), None)
}

fn setup_page_proven(nodes: &[AXNode], descriptor: &BrowserSetupDescriptor) -> bool {
    let exact_url = omnibox_reads_setup_url(nodes, descriptor);
    let exact_page = nodes.iter().any(|node| {
        node.role == "AXWebArea"
            && descriptor
                .page_titles
                .iter()
                .any(|title| field_equals(node, title))
    });
    let exact_heading = nodes
        .iter()
        .any(|node| node.role == "AXHeading" && field_equals(node, descriptor.page_heading));
    exact_url && exact_page && exact_heading
}

fn native_setup_page_proven(nodes: &[AXNode], descriptor: &BrowserSetupDescriptor) -> bool {
    let exact_urls = distinct_elements(
        nodes.iter().enumerate().filter(|(_, node)| {
            node.role == "AXTextField"
                && field_equals(node, "Address and search bar")
                && node
                    .value
                    .as_deref()
                    .is_some_and(|value| value.trim().eq_ignore_ascii_case(descriptor.setup_url))
        }),
        is_same_element,
    )
    .len();
    let exact_selected_tabs = distinct_elements(
        nodes.iter().enumerate().filter(|(_, node)| {
            node.role == "AXRadioButton"
                && node.selected == Some(true)
                && descriptor
                    .page_titles
                    .iter()
                    .any(|title| tab_name_matches_title(node, title))
        }),
        is_same_element,
    )
    .len();
    let omnibox_popup_open = nodes
        .iter()
        .any(|node| node.role == "AXWebArea" && field_equals(node, "Omnibox Popup"));
    exact_urls == 1 && exact_selected_tabs == 1 && !omnibox_popup_open
}

fn native_setup_page_committed(
    pid: i32,
    nodes: &[AXNode],
    descriptor: &BrowserSetupDescriptor,
) -> bool {
    if !native_setup_page_proven(nodes, descriptor) {
        return false;
    }
    let exact_omnibox = nodes.iter().find(|node| {
        node.role == "AXTextField"
            && node.element_index.is_some()
            && field_equals(node, "Address and search bar")
            && node
                .value
                .as_deref()
                .is_some_and(|value| value.trim().eq_ignore_ascii_case(descriptor.setup_url))
    });
    let Some(exact_omnibox) = exact_omnibox else {
        return false;
    };
    let focused = unsafe { focused_element_of_pid(pid) };
    let omnibox_focused = focused.is_some_and(|element| {
        let matches = is_same_element(element as usize, exact_omnibox.element_ptr);
        unsafe { CFRelease(element as CFTypeRef) };
        matches
    });
    // After background typing the omnibox keeps AX focus with the committed
    // URL and no popup (both proven above); that is not an active edit.
    !omnibox_focused || super::platform::guarded_attach_active()
}

fn exact_setup_checkbox(
    tree: &TreeWalkResult,
    descriptor: &BrowserSetupDescriptor,
) -> Result<Option<usize>, BrowserRefusal> {
    if tree.truncated {
        return Err(BrowserRefusal::new(
            BrowserRefusalCode::BrowserWrongTargetRefused,
            format!(
                "{}'s setup accessibility proof was truncated",
                descriptor.product_name
            ),
        ));
    }
    let nodes = &tree.nodes;
    if !setup_page_proven(nodes, descriptor) {
        return Ok(None);
    }
    unique_actionable(nodes, "AXCheckBox", descriptor.checkbox_label, "AXPress")
}

fn unique_omnibox(
    nodes: &[AXNode],
    descriptor: &BrowserSetupDescriptor,
) -> Result<usize, BrowserRefusal> {
    unique_actionable(nodes, "AXTextField", "Address and search bar", "AXPress")?.ok_or_else(|| {
        BrowserRefusal::new(
            BrowserRefusalCode::BrowserWrongTargetRefused,
            format!(
                "the approved {} window has no exact address-and-search field",
                descriptor.product_name
            ),
        )
    })
}

fn is_exact_setup_suggestion(value: &str, setup_url: &str) -> bool {
    let value = value.trim();
    value.eq_ignore_ascii_case(setup_url)
        || value.strip_prefix(setup_url).is_some_and(|suffix| {
            suffix.eq_ignore_ascii_case(", press Tab then Enter to Remove Suggestion.")
        })
}

fn node_is_exact_setup_suggestion(node: &AXNode, setup_url: &str) -> bool {
    [
        node.title.as_deref(),
        node.value.as_deref(),
        node.description.as_deref(),
        node.help.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|value| is_exact_setup_suggestion(value, setup_url))
}

fn exact_omnibox_suggestion(
    nodes: &[AXNode],
    descriptor: &BrowserSetupDescriptor,
) -> Result<Option<usize>, BrowserRefusal> {
    let omniboxes = distinct_elements(
        nodes.iter().enumerate().filter(|(_, node)| {
            node.role == "AXTextField"
                && field_equals(node, "Address and search bar")
                && node
                    .value
                    .as_deref()
                    .is_some_and(|value| value.trim().eq_ignore_ascii_case(descriptor.setup_url))
        }),
        is_same_element,
    )
    .len();
    match omniboxes {
        0 => return Ok(None),
        1 => {}
        _ => {
            return Err(BrowserRefusal::new(
                BrowserRefusalCode::BrowserWrongTargetRefused,
                format!(
                    "{} exposed multiple exact address fields containing the setup URL",
                    descriptor.product_name
                ),
            ))
        }
    }
    let popups = distinct_elements(
        nodes
            .iter()
            .enumerate()
            .filter(|(_, node)| node.role == "AXWebArea" && field_equals(node, "Omnibox Popup")),
        is_same_element,
    );
    let (popup_index, popup) = match popups.as_slice() {
        [] => return Ok(None),
        [(index, popup)] => (*index, *popup),
        _ => {
            return Err(BrowserRefusal::new(
                BrowserRefusalCode::BrowserWrongTargetRefused,
                format!(
                    "{} exposed multiple exact omnibox suggestion popups",
                    descriptor.product_name
                ),
            ))
        }
    };
    let end = nodes
        .iter()
        .enumerate()
        .skip(popup_index + 1)
        .find(|(_, node)| node.depth <= popup.depth)
        .map_or(nodes.len(), |(index, _)| index);
    let matches = distinct_elements(
        nodes[popup_index + 1..end]
            .iter()
            .enumerate()
            .filter(|(_, node)| {
                node.role == "AXMenuItem"
                    && node_is_exact_setup_suggestion(node, descriptor.setup_url)
                    && has_action(node, "AXPress")
            }),
        is_same_element,
    );
    match matches.as_slice() {
        [] => Ok(None),
        [(_, node)] => Ok(Some(node.element_ptr)),
        _ => Err(BrowserRefusal::new(
            BrowserRefusalCode::BrowserWrongTargetRefused,
            format!(
                "{} exposed multiple exact setup URL suggestions",
                descriptor.product_name
            ),
        )),
    }
}

fn new_tab_button(
    nodes: &[AXNode],
    descriptor: &BrowserSetupDescriptor,
) -> Result<usize, BrowserRefusal> {
    unique_actionable(nodes, "AXButton", "New Tab", "AXPress")?.ok_or_else(|| {
        BrowserRefusal::new(
            BrowserRefusalCode::BrowserWrongTargetRefused,
            format!(
                "the approved {} window has no exact New Tab button",
                descriptor.product_name
            ),
        )
    })
}

/// The width in points of Chromium's narrowest tab. Tabs shrink to this before
/// the strip is full; after that, Chromium leaves the tabs that do not fit out
/// of its accessibility tree.
const NARROWEST_TAB: f64 = 32.0;

/// Whether one more tab at the end of the strip might not be shown: with the
/// room it takes shared among all of them, the tabs would be at their narrowest
/// or within a point of it.
fn tab_strip_is_crowded(nodes: &[AXNode]) -> bool {
    let tabs = shown_tabs(nodes);
    let limit = NARROWEST_TAB + NARROWEST_TAB / tabs.len().max(1) as f64 + 1.0;
    tabs.iter()
        .any(|tab| !tab_is_selected(tab) && tab.frame.is_some_and(|[_, _, width, _]| width < limit))
}

/// The selected tab, when a tab opened next to it will be shown: it is shown
/// itself, and so is one after it.
fn selected_tab_with_room_beside(nodes: &[AXNode]) -> Option<usize> {
    let tabs = shown_tabs(nodes);
    let place = tabs.iter().position(|tab| tab_is_selected(tab))?;
    (place + 1 < tabs.len()).then(|| tabs[place].element_ptr)
}

fn shown_tabs(nodes: &[AXNode]) -> Vec<&AXNode> {
    distinct_elements(
        nodes.iter().enumerate().filter(|(_, node)| {
            node.role == "AXRadioButton" && node.element_index.is_some() && !node.in_web_content
        }),
        is_same_element,
    )
    .into_iter()
    .map(|(_, tab)| tab)
    .collect()
}

/// Set while [`with_background_key_window`] runs: the browser window is key
/// inside the browser on purpose, so the self-activation guard must not hand
/// key focus back to the user's window in the middle of it.
pub(crate) static BACKGROUND_KEY_TURN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Run `body` with the approved browser window made key inside the browser
/// only: a focus record goes to that window and none to the user's front app,
/// so the browser is neither activated nor raised and the user's window keeps
/// key status. Keyboard events posted to the browser's pid then reach its
/// focused control. Used only under the guarded background attach.
fn with_background_key_window<T>(pid: i32, window_id: u32, body: impl FnOnce() -> T) -> T {
    BACKGROUND_KEY_TURN.store(true, std::sync::atomic::Ordering::SeqCst);
    crate::input::mouse::prepare_background_pixel_click(pid, window_id);
    let result = body();
    BACKGROUND_KEY_TURN.store(false, std::sync::atomic::Ordering::SeqCst);
    result
}

fn is_same_element(left: usize, right: usize) -> bool {
    unsafe { CFEqual(left as CFTypeRef, right as CFTypeRef) != 0 }
}

/// What one walk after the New Tab press shows.
#[derive(Debug, PartialEq, Eq)]
enum NewTab {
    /// No tab that was not there before the press.
    Missing,
    /// One new tab, in a walk that was cut off: another one may be missing.
    CutOff,
    /// Exactly one new tab, with its distinct Close buttons. An empty list
    /// means the browser has not exposed the button (yet).
    One {
        tab: usize,
        close_buttons: Vec<usize>,
    },
    Several,
}

fn find_new_tab(
    before: &[AXNode],
    after: &TreeWalkResult,
    same_element: impl Fn(usize, usize) -> bool,
    descriptor: &BrowserSetupDescriptor,
) -> NewTab {
    let prior_tabs = before
        .iter()
        .filter(|node| node.role == "AXRadioButton" && node.element_index.is_some())
        .map(|node| node.element_ptr)
        .collect::<Vec<_>>();
    let new_tabs = distinct_elements(
        after.nodes.iter().enumerate().filter(|(_, node)| {
            node.role == "AXRadioButton"
                && node.element_index.is_some()
                && !prior_tabs
                    .iter()
                    .any(|prior| same_element(*prior, node.element_ptr))
        }),
        &same_element,
    );
    match new_tabs.as_slice() {
        [] => NewTab::Missing,
        [_] if !walk_is_complete(after) => NewTab::CutOff,
        [(index, tab)] => NewTab::One {
            tab: tab.element_ptr,
            close_buttons: tab_close_buttons(&after.nodes, *index, same_element, descriptor),
        },
        _ => NewTab::Several,
    }
}

/// The distinct Close buttons inside the tab at `tab_index`.
fn tab_close_buttons(
    nodes: &[AXNode],
    tab_index: usize,
    same_element: impl Fn(usize, usize) -> bool,
    descriptor: &BrowserSetupDescriptor,
) -> Vec<usize> {
    let depth = nodes[tab_index].depth;
    let end = nodes
        .iter()
        .enumerate()
        .skip(tab_index + 1)
        .find(|(_, node)| node.depth <= depth)
        .map_or(nodes.len(), |(index, _)| index);
    distinct_elements(
        nodes[tab_index + 1..end]
            .iter()
            .enumerate()
            .filter(|(_, node)| {
                node.role == "AXButton"
                    && descriptor
                        .tab_close_labels
                        .iter()
                        .any(|label| field_equals(node, label))
                    && has_action(node, "AXPress")
            }),
        same_element,
    )
    .into_iter()
    .map(|(_, node)| node.element_ptr)
    .collect()
}

/// Whether a native tab reports itself selected: AXSelected, or the radio
/// button's own value where that attribute is missing.
fn tab_is_selected(node: &AXNode) -> bool {
    node.selected
        .unwrap_or_else(|| node.value_state.as_deref() == Some("1"))
}

/// The window's selected tab, when it is `tab` and no other tab is selected.
fn only_selected_tab(
    nodes: &[AXNode],
    tab: usize,
    same_element: impl Fn(usize, usize) -> bool,
) -> Option<&AXNode> {
    let selected = distinct_elements(
        nodes
            .iter()
            .enumerate()
            .filter(|(_, node)| node.role == "AXRadioButton" && tab_is_selected(node)),
        &same_element,
    );
    match selected.as_slice() {
        [(_, node)] if node.element_index.is_some() && same_element(node.element_ptr, tab) => {
            Some(*node)
        }
        _ => None,
    }
}

fn only_address_field(
    nodes: &[AXNode],
    same_element: impl Fn(usize, usize) -> bool,
) -> Option<&AXNode> {
    let omniboxes = distinct_elements(
        nodes.iter().enumerate().filter(|(_, node)| {
            node.role == "AXTextField" && field_equals(node, "Address and search bar")
        }),
        same_element,
    );
    match omniboxes.as_slice() {
        [(_, omnibox)] => Some(*omnibox),
        _ => None,
    }
}

/// Whether the window's one address field was read and is empty. The walker
/// reports an empty field's hint text as its value.
fn address_is_empty(nodes: &[AXNode]) -> bool {
    only_address_field(nodes, is_same_element).is_some_and(|omnibox| {
        omnibox.value.as_deref().is_some_and(|value| {
            value.trim().is_empty() || Some(value) == omnibox.placeholder.as_deref()
        })
    })
}

/// Whether `tab` is the only selected tab and still shows what setup put
/// there: the setup page, or the blank new tab when setup stopped before the
/// page loaded. A blank tab's address field is empty or holds as much of the
/// setup URL as setup had typed.
fn tab_shows_setup(
    nodes: &[AXNode],
    tab: usize,
    same_element: impl Fn(usize, usize) -> bool,
    descriptor: &BrowserSetupDescriptor,
) -> bool {
    let Some(tab) = only_selected_tab(nodes, tab, &same_element) else {
        return false;
    };
    let Some(omnibox) = only_address_field(nodes, same_element) else {
        return false;
    };
    // The walker reports an empty field's hint text as its value.
    let address = if omnibox.value == omnibox.placeholder {
        ""
    } else {
        omnibox.value.as_deref().unwrap_or_default().trim()
    };
    let setup_page = address.eq_ignore_ascii_case(descriptor.setup_url)
        && descriptor
            .page_titles
            .iter()
            .any(|title| tab_name_matches_title(tab, title));
    let blank_tab = tab_name_matches_title(tab, "New Tab")
        && descriptor
            .setup_url
            .get(..address.len())
            .is_some_and(|typed| typed.eq_ignore_ascii_case(address));
    setup_page || blank_tab
}

#[derive(Debug, PartialEq, Eq)]
enum CloseStep {
    /// Nothing is proven (yet), or a close is still taking effect.
    Wait,
    PressButton(usize),
    SendShortcut,
    Closed,
}

/// The next step towards closing `tab`, from one fresh walk.
fn next_close_step(
    tree: &TreeWalkResult,
    tab: usize,
    close_sent: bool,
    same_element: impl Fn(usize, usize) -> bool,
    descriptor: &BrowserSetupDescriptor,
) -> CloseStep {
    if !walk_is_complete(tree) {
        return CloseStep::Wait;
    }
    let index = tree.nodes.iter().position(|node| {
        node.role == "AXRadioButton"
            && node.element_index.is_some()
            && same_element(node.element_ptr, tab)
    });
    match index {
        None if close_sent => CloseStep::Closed,
        Some(index) if !close_sent => {
            match tab_close_buttons(&tree.nodes, index, &same_element, descriptor).as_slice() {
                [button] => CloseStep::PressButton(*button),
                _ if tab_shows_setup(&tree.nodes, tab, &same_element, descriptor) => {
                    CloseStep::SendShortcut
                }
                _ => CloseStep::Wait,
            }
        }
        _ => CloseStep::Wait,
    }
}

/// Whether WindowServer lists windows, but not this one. An empty list is a
/// failed read and proves nothing.
fn window_is_gone(windows: &[WindowInfo], window_id: u32) -> bool {
    !windows.is_empty() && windows.iter().all(|window| window.window_id != window_id)
}

/// How long setup waits for the Close button of a new tab that is otherwise
/// ready to use.
const CLOSE_BUTTON_GRACE: Duration = Duration::from_millis(300);

/// How long closing the setup tab may wait for a proof, or for a sent close to
/// take effect. It re-walks the window because the proof is the whole tab
/// strip, and this blocking thread has no run loop for an AXObserver.
const SETUP_TAB_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// The tab setup opened. Its accessibility element is its identity: it did not
/// exist before the New Tab press.
struct SetupTab {
    pid: i32,
    window_id: u32,
    element: usize,
    close_button: Option<usize>,
    /// A close went out, or may have. Never send another: a late first one
    /// would leave the second to close the next tab.
    close_sent: bool,
}

impl SetupTab {
    /// Retains both elements until drop.
    fn new(pid: i32, window_id: u32, element: usize, close_button: Option<usize>) -> Self {
        for element in [Some(element), close_button].into_iter().flatten() {
            unsafe { CFRetain(element as CFTypeRef) };
        }
        Self {
            pid,
            window_id,
            element,
            close_button,
            close_sent: false,
        }
    }

    /// Close the tab by the first proof that holds: its own Close button, or,
    /// where `allow_shortcut` is set, Command-W while it is provably the
    /// window's selected tab. Returns whether the tab is proven gone; without a
    /// proof nothing is sent.
    ///
    /// DevTools is not used: the existing-profile method policy has no
    /// `Target.closeTarget`, a connection of setup's own could raise another
    /// consent prompt, and the endpoint is gone after the switch is turned off.
    fn close(&mut self, descriptor: &BrowserSetupDescriptor, allow_shortcut: bool) -> bool {
        if let Some(button) = self.close_button.take() {
            self.press_close_button(button);
            unsafe { CFRelease(button as CFTypeRef) };
        }
        let mut deadline = Instant::now() + SETUP_TAB_CLOSE_TIMEOUT;
        // Trying the shortcut moves the browser's key window, so only once.
        let mut try_shortcut = allow_shortcut;
        loop {
            let tree = walk_window_controls(self.pid, self.window_id);
            let step = self.next_step(&tree, descriptor);
            if let CloseStep::PressButton(button) = step {
                self.press_close_button(button);
                if self.close_sent {
                    deadline = Instant::now() + SETUP_TAB_CLOSE_TIMEOUT;
                }
            }
            release_actionable_nodes(&tree.nodes);
            if step == CloseStep::Closed {
                return true;
            }
            if step == CloseStep::SendShortcut && try_shortcut {
                try_shortcut = false;
                if self.close_by_shortcut(descriptor) {
                    return true;
                }
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn next_step(&self, tree: &TreeWalkResult, descriptor: &BrowserSetupDescriptor) -> CloseStep {
        // Closing a window's last tab closes the window, so there is no tab
        // strip left to read. A walk that merely failed to find the window is
        // not that proof.
        if self.close_sent
            && tree.window_scope == Some(WindowScope::NotFound)
            && window_is_gone(&crate::windows::all_windows_any_layer(), self.window_id)
        {
            return CloseStep::Closed;
        }
        next_close_step(
            tree,
            self.element,
            self.close_sent,
            is_same_element,
            descriptor,
        )
    }

    /// An accepted press does not prove that the tab closed; the next walk does.
    fn press_close_button(&mut self, button: usize) {
        let result = unsafe { perform_action(button as AXUIElementRef, "AXPress") };
        self.close_sent = press_may_have_landed(result);
    }

    /// Command-W for the approved window only. Returns whether the tab closed.
    fn close_by_shortcut(&mut self, descriptor: &BrowserSetupDescriptor) -> bool {
        let (pid, window_id) = (self.pid, self.window_id);
        if super::platform::guarded_attach_active() {
            with_background_key_window(pid, window_id, || self.send_shortcut(descriptor))
        } else {
            self.send_shortcut(descriptor)
        }
    }

    /// Make the approved window the browser's key window, take the proof again
    /// from a fresh walk, then send the keys. The window stays key until the
    /// tab is gone, so a late key event cannot reach another window.
    fn send_shortcut(&mut self, descriptor: &BrowserSetupDescriptor) -> bool {
        let (pid, window_id) = (self.pid, self.window_id);
        let Ok(_key_window) = crate::input::skylight::enter_exact_window_key(pid, window_id) else {
            return false;
        };
        let step = self.fresh_step(descriptor);
        let key_window = focused_window_id_of_pid(pid).map(|window| window.own);
        if step != CloseStep::SendShortcut || key_window != Some(window_id) {
            return false;
        }
        // The last read before the keys: the user may have switched tabs, or
        // closed this one, since the walk.
        if !self.is_selected_now() {
            return false;
        }
        self.close_sent = true;
        // On an error the key-down may still have gone out, so wait either way.
        let _ = crate::input::keyboard::press_key(pid, "w", &["cmd"]);
        let deadline = Instant::now() + SETUP_TAB_CLOSE_TIMEOUT;
        loop {
            let closed = self.fresh_step(descriptor) == CloseStep::Closed;
            if closed || Instant::now() >= deadline {
                return closed;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// `tab_is_selected`, read from the live element. A tab that cannot be read
    /// is not proven selected.
    fn is_selected_now(&self) -> bool {
        let element = self.element as AXUIElementRef;
        unsafe {
            copy_binary_attr(element, "AXSelected").or_else(|| copy_binary_attr(element, "AXValue"))
                == Some(true)
        }
    }

    /// The next step from a new walk. A button it names is already released:
    /// only `close` presses one.
    fn fresh_step(&self, descriptor: &BrowserSetupDescriptor) -> CloseStep {
        let tree = walk_window_controls(self.pid, self.window_id);
        let step = self.next_step(&tree, descriptor);
        release_actionable_nodes(&tree.nodes);
        step
    }
}

impl Drop for SetupTab {
    fn drop(&mut self) {
        for element in [Some(self.element), self.close_button]
            .into_iter()
            .flatten()
        {
            unsafe { CFRelease(element as CFTypeRef) };
        }
    }
}

/// Whether an AXPress with this result may have reached the control. Only an
/// element that is gone, or has no such action, certainly received nothing; a
/// timeout, for one, says nothing about delivery.
fn press_may_have_landed(result: AXError) -> bool {
    result != kAXErrorInvalidUIElement && result != kAXErrorActionUnsupported
}

/// A refusal after the New Tab press with no tab proven to be setup's own, so
/// none is closed. `opened` is `true`, or `"unknown"` when no new tab was seen.
fn unclosed_new_tab_refusal(
    message: String,
    opened: serde_json::Value,
    foregrounded: bool,
) -> BrowserRefusal {
    BrowserRefusal::new(BrowserRefusalCode::BrowserWrongTargetRefused, message).with_detail(
        serde_json::json!({
            "setup_side_effects": {
                "opened_setup_page": opened,
                "closed_setup_page": false,
                "enabled_remote_debugging": false,
                "foregrounded_window": foregrounded,
            }
        }),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckboxState {
    Off,
    On,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct PixelCheckbox {
    screen_x: f64,
    screen_y: f64,
    window_local_x: f64,
    window_local_y: f64,
    window_frame: [f64; 4],
    state: CheckboxState,
}

impl PixelCheckbox {
    fn same_control_as(self, other: Self, tolerance: f64) -> bool {
        (self.window_local_x - other.window_local_x).abs() <= tolerance
            && (self.window_local_y - other.window_local_y).abs() <= tolerance
            && frames_agree(self.window_frame, other.window_frame, tolerance)
    }
}

/// A system prompt, such as macOS's local-network consent alert, can take key
/// focus at the moment the bounded setup click lands and swallow it. Retry the
/// same proven control a bounded number of times, only after the previous click
/// had time to flip it, so a delivered click is never repeated into a toggle.
const PIXEL_CHECKBOX_MAX_ATTEMPTS: u8 = 3;
const PIXEL_CHECKBOX_RETRY_SETTLE: Duration = Duration::from_millis(1500);

fn pixel_checkbox_click_allowed(
    attempts: u8,
    last_attempt: Option<Instant>,
    now: Instant,
    original: Option<PixelCheckbox>,
    observed: PixelCheckbox,
) -> bool {
    attempts < PIXEL_CHECKBOX_MAX_ATTEMPTS
        && last_attempt.is_none_or(|last| now.duration_since(last) >= PIXEL_CHECKBOX_RETRY_SETTLE)
        && original.is_none_or(|original| original.same_control_as(observed, 3.0))
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct SetupGeometry {
    search: (u32, u32, u32, u32),
    scale_x: f64,
    scale_y: f64,
}

fn frames_agree(left: [f64; 4], right: [f64; 4], tolerance: f64) -> bool {
    left.into_iter()
        .zip(right)
        .all(|(left, right)| (left - right).abs() <= tolerance)
}

fn setup_geometry(
    window_frame: [f64; 4],
    omnibox_frame: [f64; 4],
    screenshot_size: (u32, u32),
) -> Result<SetupGeometry, &'static str> {
    if !window_frame.into_iter().all(f64::is_finite)
        || !omnibox_frame.into_iter().all(f64::is_finite)
        || window_frame[2] <= 0.0
        || window_frame[3] <= 0.0
        || screenshot_size.0 == 0
        || screenshot_size.1 == 0
    {
        return Err("invalid native or screenshot geometry");
    }
    let tolerance = 1.0;
    if omnibox_frame[0] < window_frame[0] - tolerance
        || omnibox_frame[1] < window_frame[1] - tolerance
        || omnibox_frame[0] + omnibox_frame[2] > window_frame[0] + window_frame[2] + tolerance
        || omnibox_frame[1] + omnibox_frame[3] > window_frame[1] + window_frame[3] + tolerance
    {
        return Err("address-field frame is outside the captured window");
    }
    let scale_x = f64::from(screenshot_size.0) / window_frame[2];
    let scale_y = f64::from(screenshot_size.1) / window_frame[3];
    if !scale_x.is_finite()
        || !scale_y.is_finite()
        || scale_x <= 0.0
        || scale_y <= 0.0
        || (scale_x - scale_y).abs() > 0.15
    {
        return Err("screenshot and native window scales disagree");
    }
    let local_omnibox_bottom = omnibox_frame[1] + omnibox_frame[3] - window_frame[1];
    if local_omnibox_bottom < -tolerance || local_omnibox_bottom > window_frame[3] + tolerance {
        return Err("address-field frame has invalid window-local geometry");
    }
    let left = (window_frame[2] * 0.15 * scale_x).round().max(0.0) as u32;
    let top = ((local_omnibox_bottom + 30.0) * scale_y)
        .round()
        .min(f64::from(screenshot_size.1)) as u32;
    let right = (window_frame[2] * 0.40 * scale_x)
        .round()
        .clamp(0.0, f64::from(screenshot_size.0)) as u32;
    let bottom = ((local_omnibox_bottom + 150.0) * scale_y)
        .round()
        .clamp(0.0, f64::from(screenshot_size.1)) as u32;
    if left >= right || top >= bottom {
        return Err("bounded setup search region is empty");
    }
    Ok(SetupGeometry {
        search: (left, top, right, bottom),
        scale_x,
        scale_y,
    })
}

fn pixel_to_screen(
    window_frame: [f64; 4],
    pixel: (u32, u32),
    geometry: SetupGeometry,
) -> (f64, f64, f64, f64) {
    let local_x = f64::from(pixel.0) / geometry.scale_x;
    let local_y = f64::from(pixel.1) / geometry.scale_y;
    (
        window_frame[0] + local_x,
        window_frame[1] + local_y,
        local_x,
        local_y,
    )
}

fn unique_pixel_checkbox(
    matches: &[(u32, u32, CheckboxState)],
    window_frame: [f64; 4],
    geometry: SetupGeometry,
    descriptor: &BrowserSetupDescriptor,
) -> Result<Option<PixelCheckbox>, BrowserRefusal> {
    let [(center_x, center_y, state)] = matches else {
        return match matches.len() {
            0 => Ok(None),
            _ => Err(BrowserRefusal::new(
                BrowserRefusalCode::BrowserWrongTargetRefused,
                format!(
                    "{}'s exact setup page exposed multiple checkbox-shaped controls in the bounded trusted region",
                    descriptor.product_name
                ),
            )),
        };
    };
    let (screen_x, screen_y, window_local_x, window_local_y) =
        pixel_to_screen(window_frame, (*center_x, *center_y), geometry);
    Ok(Some(PixelCheckbox {
        screen_x,
        screen_y,
        window_local_x,
        window_local_y,
        window_frame,
        state: *state,
    }))
}

fn is_checkbox_edge_pixel(pixel: image::Rgba<u8>) -> bool {
    let [red, green, blue, _] = pixel.0;
    let max = red.max(green).max(blue);
    let min = red.min(green).min(blue);
    let neutral_outline = max.saturating_sub(min) <= 20 && (70..=225).contains(&max);
    let chrome_blue = blue > 140 && blue > red.saturating_add(35) && blue > green;
    neutral_outline || chrome_blue
}

fn is_chrome_blue(pixel: image::Rgba<u8>) -> bool {
    let [red, green, blue, _] = pixel.0;
    blue > 140 && blue > red.saturating_add(35) && blue > green
}

fn has_checkbox_border_coverage(
    component: &[(u32, u32)],
    bounds: (u32, u32, u32, u32),
    scale: f64,
) -> bool {
    let (min_x, min_y, max_x, max_y) = bounds;
    let width = max_x - min_x + 1;
    let height = max_y - min_y + 1;
    let corner_inset = (2.0 * scale).round().max(2.0) as u32;
    let doubled_inset = corner_inset.saturating_mul(2);
    if width <= doubled_inset || height <= doubled_inset {
        return false;
    }
    let horizontal_span = width - doubled_inset;
    let vertical_span = height - doubled_inset;
    let horizontal_edges = [min_y, max_y].into_iter().all(|sample_y| {
        let edge_pixels = component
            .iter()
            .filter(|(sample_x, component_y)| {
                *component_y == sample_y
                    && *sample_x >= min_x + corner_inset
                    && *sample_x <= max_x - corner_inset
            })
            .count() as u32;
        edge_pixels * 3 >= horizontal_span * 2
    });
    let vertical_edges = [min_x, max_x].into_iter().all(|sample_x| {
        let edge_pixels = component
            .iter()
            .filter(|(component_x, sample_y)| {
                *component_x == sample_x
                    && *sample_y >= min_y + corner_inset
                    && *sample_y <= max_y - corner_inset
            })
            .count() as u32;
        edge_pixels * 3 >= vertical_span * 2
    });
    horizontal_edges && vertical_edges
}

fn detect_checkbox_pixels(
    image: &image::RgbaImage,
    search: (u32, u32, u32, u32),
    scale: f64,
) -> Vec<(u32, u32, CheckboxState)> {
    use std::collections::VecDeque;

    let (left, top, right, bottom) = search;
    if left >= right || top >= bottom || right > image.width() || bottom > image.height() {
        return Vec::new();
    }
    let width = right - left;
    let height = bottom - top;
    let mut visited = vec![false; (width * height) as usize];
    let min_side = (9.0 * scale).round().max(7.0) as u32;
    let max_side = (30.0 * scale).round().max(min_side as f64) as u32;
    let mut candidates = Vec::new();

    for y in top..bottom {
        for x in left..right {
            let local = ((y - top) * width + (x - left)) as usize;
            if visited[local] || !is_checkbox_edge_pixel(*image.get_pixel(x, y)) {
                continue;
            }
            visited[local] = true;
            let mut queue = VecDeque::from([(x, y)]);
            let mut component = Vec::new();
            let (mut min_x, mut max_x, mut min_y, mut max_y) = (x, x, y, y);
            while let Some((current_x, current_y)) = queue.pop_front() {
                component.push((current_x, current_y));
                min_x = min_x.min(current_x);
                max_x = max_x.max(current_x);
                min_y = min_y.min(current_y);
                max_y = max_y.max(current_y);
                for delta_y in -1i32..=1 {
                    for delta_x in -1i32..=1 {
                        if delta_x == 0 && delta_y == 0 {
                            continue;
                        }
                        let next_x = current_x as i32 + delta_x;
                        let next_y = current_y as i32 + delta_y;
                        if next_x < left as i32
                            || next_x >= right as i32
                            || next_y < top as i32
                            || next_y >= bottom as i32
                        {
                            continue;
                        }
                        let next_x = next_x as u32;
                        let next_y = next_y as u32;
                        let next_local = ((next_y - top) * width + (next_x - left)) as usize;
                        if !visited[next_local]
                            && is_checkbox_edge_pixel(*image.get_pixel(next_x, next_y))
                        {
                            visited[next_local] = true;
                            queue.push_back((next_x, next_y));
                        }
                    }
                }
            }

            let component_width = max_x - min_x + 1;
            let component_height = max_y - min_y + 1;
            let side_delta = component_width.abs_diff(component_height);
            if component_width < min_side
                || component_width > max_side
                || component_height < min_side
                || component_height > max_side
                || side_delta > (3.0 * scale).round().max(2.0) as u32
            {
                continue;
            }
            let perimeter = 2 * (component_width + component_height);
            if component.len() < (perimeter / 3) as usize {
                continue;
            }
            if !has_checkbox_border_coverage(
                component.as_slice(),
                (min_x, min_y, max_x, max_y),
                scale,
            ) {
                continue;
            }
            let center_x = (min_x + max_x) / 2;
            let center_y = (min_y + max_y) / 2;
            let blue_pixels = (min_y..=max_y)
                .flat_map(|sample_y| {
                    (min_x..=max_x).map(move |sample_x| *image.get_pixel(sample_x, sample_y))
                })
                .filter(|pixel| is_chrome_blue(*pixel))
                .count();
            let area = (component_width * component_height) as usize;
            let state = if blue_pixels * 4 >= area {
                CheckboxState::On
            } else {
                let center = *image.get_pixel(center_x, center_y);
                let [red, green, blue, _] = center.0;
                let light_center = red >= 235 && green >= 235 && blue >= 235;
                let dark_center = red.max(green).max(blue) <= 100
                    && red.max(green).max(blue) - red.min(green).min(blue) <= 18;
                if !light_center && !dark_center {
                    continue;
                }
                CheckboxState::Off
            };
            candidates.push((center_x, center_y, state));
        }
    }
    candidates
}

fn exact_pixel_setup_checkbox(
    pid: i32,
    tree: &TreeWalkResult,
    window_id: u32,
    descriptor: &BrowserSetupDescriptor,
    navigation_committed: bool,
) -> Result<Option<PixelCheckbox>, BrowserRefusal> {
    if !navigation_committed {
        return Ok(None);
    }
    if tree.truncated {
        return Err(BrowserRefusal::new(
            BrowserRefusalCode::BrowserWrongTargetRefused,
            format!(
                "{}'s setup accessibility proof was truncated",
                descriptor.product_name
            ),
        ));
    }
    let nodes = &tree.nodes;
    if !native_setup_page_committed(pid, nodes, descriptor) {
        return Ok(None);
    }
    let window_frames = distinct_elements(
        nodes
            .iter()
            .enumerate()
            .filter(|(_, node)| node.role == "AXWindow"),
        is_same_element,
    )
    .iter()
    .filter_map(|(_, node)| node.frame)
    .collect::<Vec<_>>();
    let [window_frame] = window_frames.as_slice() else {
        return Err(BrowserRefusal::new(
            BrowserRefusalCode::BrowserWrongTargetRefused,
            format!(
                "{}'s exact setup tab did not expose one native window frame",
                descriptor.product_name
            ),
        ));
    };
    let omnibox_frames = distinct_elements(
        nodes.iter().enumerate().filter(|(_, node)| {
            node.role == "AXTextField"
                && node.element_index.is_some()
                && field_equals(node, "Address and search bar")
                && node
                    .value
                    .as_deref()
                    .is_some_and(|value| value.trim().eq_ignore_ascii_case(descriptor.setup_url))
        }),
        is_same_element,
    )
    .iter()
    .filter_map(|(_, node)| node.frame)
    .collect::<Vec<_>>();
    let [omnibox_frame] = omnibox_frames.as_slice() else {
        return Err(BrowserRefusal::new(
            BrowserRefusalCode::BrowserWrongTargetRefused,
            format!(
                "{}'s exact setup tab did not expose one address-field frame",
                descriptor.product_name
            ),
        ));
    };
    let capture_bounds = crate::windows::window_bounds_by_id(window_id).ok_or_else(|| {
        BrowserRefusal::new(
            BrowserRefusalCode::BrowserWrongTargetRefused,
            format!(
                "{}'s exact setup window disappeared before capture",
                descriptor.product_name
            ),
        )
    })?;
    let capture_frame = [
        capture_bounds.x,
        capture_bounds.y,
        capture_bounds.width,
        capture_bounds.height,
    ];
    if !frames_agree(*window_frame, capture_frame, 1.0) {
        return Err(BrowserRefusal::new(
            BrowserRefusalCode::BrowserWrongTargetRefused,
            format!(
                "{}'s native and captured setup-window bounds disagree",
                descriptor.product_name
            ),
        ));
    }
    let png = crate::capture::screenshot_window_bytes(window_id).map_err(|error| {
        BrowserRefusal::new(
            BrowserRefusalCode::BrowserRouteUnavailable,
            format!(
                "could not capture {}'s exact setup window: {error}",
                descriptor.product_name
            ),
        )
    })?;
    let screenshot = image::load_from_memory(&png)
        .map_err(|error| {
            BrowserRefusal::new(
                BrowserRefusalCode::BrowserRouteUnavailable,
                format!(
                    "could not decode {}'s exact setup window: {error}",
                    descriptor.product_name
                ),
            )
        })?
        .to_rgba8();
    let geometry = setup_geometry(
        capture_frame,
        *omnibox_frame,
        (screenshot.width(), screenshot.height()),
    )
    .map_err(|cause| {
        BrowserRefusal::new(
            BrowserRefusalCode::BrowserWrongTargetRefused,
            format!(
                "{}'s setup screenshot geometry was refused: {cause}",
                descriptor.product_name,
            ),
        )
    })?;
    let matches = detect_checkbox_pixels(
        &screenshot,
        geometry.search,
        (geometry.scale_x + geometry.scale_y) / 2.0,
    );
    unique_pixel_checkbox(matches.as_slice(), capture_frame, geometry, descriptor)
}

fn press_pixel_checkbox(
    pid: i32,
    window_id: u32,
    checkbox: PixelCheckbox,
    descriptor: &BrowserSetupDescriptor,
    navigation_committed: bool,
) -> anyhow::Result<bool> {
    // Under the guarded background attach the browser window is on another
    // Space: the checkbox is toggled by keyboard, with Chrome left in the
    // background.
    let background = super::platform::guarded_attach_active();
    let click = |delivery: crate::input::mouse::WindowClickDelivery| -> anyhow::Result<()> {
        if matches!(
            delivery,
            crate::input::mouse::WindowClickDelivery::Foreground
        ) {
            std::thread::sleep(Duration::from_millis(60));
            if crate::apps::frontmost_pid() != Some(pid) {
                anyhow::bail!("the approved browser lost foreground before the setup click");
            }
        }
        let current = walk_tree(pid, Some(window_id), None);
        let validation = (|| {
            if current.truncated
                || !navigation_committed
                || !native_setup_page_committed(pid, &current.nodes, descriptor)
            {
                anyhow::bail!("the exact committed setup-page proof changed before the click");
            }
            let frames = current
                .nodes
                .iter()
                .filter(|node| node.role == "AXWindow")
                .filter_map(|node| node.frame)
                .collect::<Vec<_>>();
            let [frame] = frames.as_slice() else {
                anyhow::bail!("the exact setup window frame became ambiguous before the click");
            };
            if frame
                .iter()
                .zip(checkbox.window_frame)
                .any(|(current, captured)| (*current - captured).abs() > 1.0)
            {
                anyhow::bail!("the exact setup window moved before the click");
            }
            if checkbox.screen_x < frame[0]
                || checkbox.screen_y < frame[1]
                || checkbox.screen_x >= frame[0] + frame[2]
                || checkbox.screen_y >= frame[1] + frame[3]
            {
                anyhow::bail!("the setup click point left the exact window");
            }
            let refreshed = exact_pixel_setup_checkbox(pid, &current, window_id, descriptor, true)
                .map_err(|error| anyhow::anyhow!(error.message))?
                .ok_or_else(|| {
                    anyhow::anyhow!("the exact setup checkbox disappeared before the click")
                })?;
            if !checkbox.same_control_as(refreshed, 3.0) || checkbox.state != refreshed.state {
                anyhow::bail!("the exact setup checkbox changed before the click");
            }
            Ok(refreshed)
        })();
        release_actionable_nodes(&current.nodes);
        let refreshed = validation?;
        if matches!(
            delivery,
            crate::input::mouse::WindowClickDelivery::Background
        ) {
            if !toggle_checkbox_by_keyboard(pid, window_id, descriptor) {
                anyhow::bail!("the exact setup checkbox could not be toggled in the background");
            }
        } else {
            crate::input::mouse::click_at_xy_with_window_local(
                pid,
                refreshed.screen_x,
                refreshed.screen_y,
                refreshed.window_local_x,
                refreshed.window_local_y,
                window_id,
                1,
                &[],
                delivery,
            )?;
        }
        std::thread::sleep(Duration::from_millis(100));
        Ok(())
    };
    if background {
        return click(crate::input::mouse::WindowClickDelivery::Background).map(|()| false);
    }
    crate::input::skylight::with_foreground_assist(pid, window_id, || {
        click(crate::input::mouse::WindowClickDelivery::Foreground)
    })
}

/// Toggle the setup checkbox with the keyboard: give the exact AX checkbox
/// focus and send Space to the browser's pid while its window is key inside
/// the browser only. Works for a window on another Space, where a pointer
/// event cannot land. The caller re-reads the checkbox state.
fn toggle_checkbox_by_keyboard(
    pid: i32,
    window_id: u32,
    descriptor: &BrowserSetupDescriptor,
) -> bool {
    let find = |tree: &TreeWalkResult| {
        let matches = tree
            .nodes
            .iter()
            .filter(|node| {
                node.role == "AXCheckBox"
                    && node.title.as_deref() == Some(descriptor.checkbox_label)
            })
            .map(|node| node.element_ptr)
            .collect::<Vec<_>>();
        match matches.as_slice() {
            [element] => Some(*element),
            _ => None,
        }
    };
    let mut tree = walk_tree(pid, Some(window_id), None);
    let mut checkbox = find(&tree);
    if checkbox.is_none() {
        release_actionable_nodes(&tree.nodes);
        tree = walk_tree(pid, None, None);
        checkbox = find(&tree);
    }
    let Some(checkbox) = checkbox else {
        release_actionable_nodes(&tree.nodes);
        return false;
    };
    let toggled = with_background_key_window(pid, window_id, || {
        let focused = unsafe { set_bool_attr_true(checkbox as AXUIElementRef, "AXFocused") };
        std::thread::sleep(Duration::from_millis(60));
        focused == kAXErrorSuccess && crate::input::keyboard::press_key(pid, "space", &[]).is_ok()
    });
    release_actionable_nodes(&tree.nodes);
    std::thread::sleep(Duration::from_millis(150));
    toggled
}

fn checkbox_state(value: Option<bool>) -> Result<CheckboxState, BrowserRefusal> {
    match value {
        Some(false) => Ok(CheckboxState::Off),
        Some(true) => Ok(CheckboxState::On),
        None => Err(BrowserRefusal::new(
            BrowserRefusalCode::BrowserWrongTargetRefused,
            "the exact remote-debugging checkbox had an unknown checked state",
        )),
    }
}

pub struct SetupUiHandle {
    pid: i32,
    window_id: u32,
    descriptor: &'static BrowserSetupDescriptor,
    /// Committed or aborted: dropping the handle has nothing left to undo.
    settled: bool,
    /// Held by a setup; a turn-off holds its own.
    claim: Option<BrowserClaim>,
    /// `None` when the approved window already displayed the setup page.
    setup_tab: Option<SetupTab>,
    enable_attempted: bool,
    trusted_checkbox_fallback_attempted: bool,
    pixel_checkbox_attempts: u8,
    last_pixel_checkbox_attempt: Option<Instant>,
    setup_navigation_committed: bool,
    remote_debugging_mutation_possible: bool,
    pixel_checkbox: Option<PixelCheckbox>,
    pub opened_setup_page: bool,
    pub enabled_remote_debugging: bool,
    pub used_bounded_pixel_fallback: bool,
    pub focused_setup_address_field: bool,
    pub foregrounded_window: bool,
    pub injected_global_input: bool,
}

fn remote_debugging_cleanup_required(enabled: bool, mutation_possible: bool) -> bool {
    enabled || mutation_possible
}

impl SetupUiHandle {
    fn new(
        pid: i32,
        window_id: u32,
        descriptor: &'static BrowserSetupDescriptor,
        setup_tab: Option<SetupTab>,
        claim: Option<BrowserClaim>,
    ) -> Self {
        Self {
            pid,
            window_id,
            descriptor,
            settled: false,
            claim,
            opened_setup_page: setup_tab.is_some(),
            setup_tab,
            enable_attempted: false,
            trusted_checkbox_fallback_attempted: false,
            pixel_checkbox_attempts: 0,
            last_pixel_checkbox_attempt: None,
            setup_navigation_committed: false,
            remote_debugging_mutation_possible: false,
            pixel_checkbox: None,
            enabled_remote_debugging: false,
            used_bounded_pixel_fallback: false,
            focused_setup_address_field: false,
            foregrounded_window: false,
            injected_global_input: false,
        }
    }

    /// Turn the switch back off. Without `allow_input` only the checkbox's own
    /// accessibility press is tried: no click, no key and no activation.
    fn rollback_remote_debugging(&mut self, pid: i32, window_id: u32, allow_input: bool) -> bool {
        if !remote_debugging_cleanup_required(
            self.enabled_remote_debugging,
            self.remote_debugging_mutation_possible,
        ) {
            return true;
        }
        if !allow_input || super::platform::guarded_attach_active() {
            return self.untick_remote_debugging(pid, window_id, allow_input);
        }
        // A covered page can still show the state from before the press, and
        // that "off" would pass for a finished rollback.
        self.foregrounded_window = true;
        let mut done = None;
        let _ = crate::tools::invoke_menu::with_exact_window_in_front(pid, window_id, || {
            std::thread::sleep(PAGE_REFRESH);
            done = Some(self.untick_remote_debugging(pid, window_id, allow_input));
            Ok(())
        });
        // Not in front, so an "off" is no proof here; still try to untick it.
        done.unwrap_or_else(|| {
            self.untick_remote_debugging(pid, window_id, allow_input);
            false
        })
    }

    fn untick_remote_debugging(&mut self, pid: i32, window_id: u32, allow_input: bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut pressed_rollback = false;
        let mut trusted_fallback_attempted = false;
        loop {
            let tree = walk_tree(pid, Some(window_id), None);
            let checkbox = exact_setup_checkbox(&tree, self.descriptor);
            let result = match checkbox {
                Ok(Some(element)) => {
                    let value = unsafe { copy_binary_attr(element as AXUIElementRef, "AXValue") };
                    match checkbox_state(value) {
                        Ok(CheckboxState::Off) => Some(true),
                        Ok(CheckboxState::On) => {
                            if !pressed_rollback {
                                let pressed =
                                    unsafe { perform_action(element as AXUIElementRef, "AXPress") };
                                if pressed == kAXErrorSuccess {
                                    pressed_rollback = true;
                                    None
                                } else {
                                    Some(false)
                                }
                            } else if allow_input
                                && self.descriptor.product == BrowserProduct::MicrosoftEdge
                                && !trusted_fallback_attempted
                            {
                                let center =
                                    unsafe { element_screen_center(element as AXUIElementRef) };
                                trusted_fallback_attempted = true;
                                release_actionable_nodes(&tree.nodes);
                                let Some((x, y)) = center else {
                                    return false;
                                };
                                self.foregrounded_window = true;
                                self.injected_global_input = true;
                                let restored = crate::input::skylight::with_foreground_assist(
                                    pid,
                                    window_id,
                                    || {
                                        std::thread::sleep(Duration::from_millis(60));
                                        if crate::apps::frontmost_pid() != Some(pid) {
                                            anyhow::bail!(
                                                "the approved browser lost foreground before the rollback click"
                                            );
                                        }
                                        crate::input::mouse::click_at_xy_desktop_preserving_cursor(
                                            PromptInput::Refuse,
                                            x,
                                            y,
                                        )?;
                                        std::thread::sleep(Duration::from_millis(60));
                                        Ok(())
                                    },
                                )
                                .unwrap_or(false);
                                if !restored {
                                    return false;
                                }
                                std::thread::sleep(Duration::from_millis(100));
                                continue;
                            } else {
                                None
                            }
                        }
                        Err(_) => Some(false),
                    }
                }
                Ok(None) => {
                    let pixel_checkbox = exact_pixel_setup_checkbox(
                        pid,
                        &tree,
                        window_id,
                        self.descriptor,
                        self.setup_navigation_committed,
                    );
                    if matches!(pixel_checkbox, Ok(Some(_))) {
                        self.used_bounded_pixel_fallback = true;
                    }
                    match pixel_checkbox {
                        Ok(Some(
                            checkbox @ PixelCheckbox {
                                state: CheckboxState::Off,
                                ..
                            },
                        )) => Some(
                            self.pixel_checkbox
                                .is_none_or(|original| original.same_control_as(checkbox, 3.0)),
                        ),
                        Ok(Some(checkbox)) if allow_input && !trusted_fallback_attempted => {
                            if self
                                .pixel_checkbox
                                .is_some_and(|original| !original.same_control_as(checkbox, 3.0))
                            {
                                Some(false)
                            } else {
                                trusted_fallback_attempted = true;
                                release_actionable_nodes(&tree.nodes);
                                self.injected_global_input = true;
                                match press_pixel_checkbox(
                                    pid,
                                    window_id,
                                    checkbox,
                                    self.descriptor,
                                    self.setup_navigation_committed,
                                ) {
                                    Ok(fronted) => self.foregrounded_window |= fronted,
                                    Err(_) => return false,
                                }
                                std::thread::sleep(Duration::from_millis(100));
                                continue;
                            }
                        }
                        // A look that failed proves nothing; the checkbox
                        // itself can still show up before the deadline.
                        Ok(Some(_)) | Ok(None) | Err(_) => None,
                    }
                }
                Err(_) => Some(false),
            };
            release_actionable_nodes(&tree.nodes);
            if let Some(done) = result {
                if done {
                    self.enabled_remote_debugging = false;
                    self.remote_debugging_mutation_possible = false;
                }
                return done;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// The handle keeps its claim on the browser until it is dropped, so a
    /// caller with more to clean up keeps it until then.
    pub fn abort(&mut self, pid: i32, window_id: u32, error: BrowserRefusal) -> BrowserRefusal {
        let enabled_remote_debugging =
            self.enabled_remote_debugging || self.remote_debugging_mutation_possible;
        let restored_remote_debugging = with_menus_collapsed(true, || {
            self.rollback_remote_debugging(pid, window_id, true)
        });
        let used_bounded_pixel_fallback = self.used_bounded_pixel_fallback;
        let opened_setup_page = self.opened_setup_page;
        let focused_setup_address_field = self.focused_setup_address_field;
        let foregrounded_window = self.foregrounded_window;
        let injected_global_input = self.injected_global_input;
        // The page holds the checkbox, so it closes only after the rollback.
        let closed_setup_page = self.close_setup_tab();
        self.settled = true;
        let mut error = error;
        let cause = error.detail.take();
        error.with_detail(serde_json::json!({
            "setup_side_effects": {
                "opened_setup_page": opened_setup_page,
                "closed_setup_page": closed_setup_page,
                "focused_setup_address_field": focused_setup_address_field,
                "enabled_remote_debugging": enabled_remote_debugging,
                "used_bounded_pixel_fallback": used_bounded_pixel_fallback,
                "foregrounded_window": foregrounded_window,
                "injected_global_input": injected_global_input,
                "restored_remote_debugging": restored_remote_debugging,
            },
            "cause": cause,
        }))
    }

    /// Keep the setup and close its tab. Returns whether a tab was opened and
    /// is proven closed. A tab left open never undoes a setup that worked; the
    /// Linux and Windows setups still roll back in that case.
    fn close_for_success(mut self) -> bool {
        self.settled = true;
        self.close_setup_tab()
    }

    /// Close the temporary setup tab. `false` also when the approved window
    /// was already displaying the exact setup page and no tab was opened.
    fn close_setup_tab(&mut self) -> bool {
        self.setup_tab
            .as_mut()
            .is_some_and(|tab| tab.close(self.descriptor, true))
    }

    /// Undo a setup that nobody waits for any more. The user may be working in
    /// another app by now, so this only presses accessibility controls: it
    /// never activates a window, clicks or sends a key. Blocks for seconds.
    pub fn roll_back_abandoned(&mut self) {
        self.settled = true;
        let (pid, window_id) = (self.pid, self.window_id);
        let restored = with_menus_collapsed(true, || {
            self.rollback_remote_debugging(pid, window_id, false)
        });
        if !restored {
            tracing::error!(
                pid,
                window_id,
                "remote debugging may still be on: an abandoned browser setup could not turn it back off"
            );
        }
        let descriptor = self.descriptor;
        if let Some(tab) = self.setup_tab.as_mut() {
            if !tab.close(descriptor, false) {
                tracing::warn!(
                    pid,
                    window_id,
                    "an abandoned browser setup left its tab open"
                );
            }
        }
    }
}

impl Drop for SetupUiHandle {
    /// Backstop for a handle that was neither committed nor aborted, such as
    /// one whose request was cancelled. The cleanup takes seconds and the last
    /// owner can be an async worker, so it runs on a thread of its own.
    fn drop(&mut self) {
        let undo_switch = remote_debugging_cleanup_required(
            self.enabled_remote_debugging,
            self.remote_debugging_mutation_possible,
        );
        if self.settled || (self.setup_tab.is_none() && !undo_switch) {
            return;
        }
        let mut abandoned = Self::new(
            self.pid,
            self.window_id,
            self.descriptor,
            self.setup_tab.take(),
            self.claim.take(),
        );
        // One attempt: dropping this one must not start another.
        abandoned.settled = true;
        abandoned.setup_navigation_committed = self.setup_navigation_committed;
        abandoned.pixel_checkbox = self.pixel_checkbox;
        abandoned.enabled_remote_debugging = self.enabled_remote_debugging;
        abandoned.remote_debugging_mutation_possible = self.remote_debugging_mutation_possible;
        let started = std::thread::Builder::new()
            .name("browser-setup-rollback".to_owned())
            .spawn(move || abandoned.roll_back_abandoned());
        if let Err(error) = started {
            tracing::error!(%error, "could not start the rollback of an abandoned browser setup");
        }
    }
}

fn claimed_browsers() -> &'static Mutex<HashSet<i32>> {
    static CLAIMED: OnceLock<Mutex<HashSet<i32>>> = OnceLock::new();
    CLAIMED.get_or_init(|| Mutex::new(HashSet::new()))
}

/// The claim on one browser process while its remote debugging is being changed.
/// The switch, the endpoint and the consent prompt belong to the process, not to
/// a window. A setup holds it until its last step is over, even when its request
/// was cancelled. Released on drop.
pub struct BrowserClaim(i32);

impl BrowserClaim {
    pub fn take(pid: i32) -> Result<Self, BrowserRefusal> {
        if claimed_browsers().lock().unwrap().insert(pid) {
            Ok(Self(pid))
        } else {
            Err(browser_claimed())
        }
    }
}

impl Drop for BrowserClaim {
    fn drop(&mut self) {
        claimed_browsers().lock().unwrap().remove(&self.0);
    }
}

fn browser_claimed() -> BrowserRefusal {
    BrowserRefusal::new(
        BrowserRefusalCode::BrowserRouteUnavailable,
        "another request is changing this browser's remote debugging; try again in a few seconds",
    )
}

/// Refuse to attach to a claimed browser: its endpoint can be up already and
/// still go away.
pub fn refuse_claimed_browser(pid: i64) -> Result<(), BrowserRefusal> {
    if i32::try_from(pid).is_ok_and(|pid| claimed_browsers().lock().unwrap().contains(&pid)) {
        Err(browser_claimed())
    } else {
        Ok(())
    }
}

type PendingSetupKey = (i32, u32);

fn pending_setups() -> &'static Mutex<HashMap<PendingSetupKey, SetupUiHandle>> {
    static PENDING: OnceLock<Mutex<HashMap<PendingSetupKey, SetupUiHandle>>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Keep `handle` until the setup is committed or undone. Its claim rules out
/// another one for the same window.
pub fn retain_pending(pid: i32, window_id: u32, handle: SetupUiHandle) {
    pending_setups()
        .lock()
        .unwrap()
        .insert((pid, window_id), handle);
}

/// Take the retained setup of this window. Whoever takes it finishes it.
pub fn take_pending(pid: i32, window_id: u32) -> Option<SetupUiHandle> {
    pending_setups().lock().unwrap().remove(&(pid, window_id))
}

pub fn commit_pending(pid: i32, window_id: u32) -> Result<bool, BrowserRefusal> {
    let handle = take_pending(pid, window_id).ok_or_else(|| {
        BrowserRefusal::new(
            BrowserRefusalCode::BrowserBindingStale,
            "the exact pending browser setup cleanup handle is missing",
        )
    })?;
    Ok(handle.close_for_success())
}

fn set_remote_debugging(
    pid: i32,
    window_id: u32,
    descriptor: &'static BrowserSetupDescriptor,
    desired_enabled: bool,
    claim: Option<BrowserClaim>,
) -> Result<SetupUiHandle, BrowserRefusal> {
    let initial = initial_setup_tree(pid, window_id, descriptor);
    let initial_checkbox = exact_setup_checkbox(&initial, descriptor);
    let mut handle = match initial_checkbox {
        Ok(Some(_)) => SetupUiHandle::new(pid, window_id, descriptor, None, claim),
        Ok(None) => {
            // Only a complete walk can tell the new tab from the others, so
            // refuse before there is a tab to leave behind.
            if !walk_is_complete(&initial) {
                release_actionable_nodes(&initial.nodes);
                return Err(BrowserRefusal::new(
                    BrowserRefusalCode::BrowserWrongTargetRefused,
                    format!(
                        "the approved {} window's controls could not be read completely, so no setup tab was opened",
                        descriptor.product_name
                    ),
                ));
            }
            let new_tab = new_tab_button(&initial.nodes, descriptor);
            let new_tab = match new_tab {
                Ok(element) => element,
                Err(error) => {
                    release_actionable_nodes(&initial.nodes);
                    return Err(error);
                }
            };
            // At the end of a full strip the new tab would be invisible, and so
            // could be neither proven nor closed. Next to the selected tab it
            // shows, but that menu item needs the browser in front.
            // Turning the switch back off comes forward even from another Space:
            // leaving it on would be worse.
            let crowded = tab_strip_is_crowded(&initial.nodes);
            let beside = selected_tab_with_room_beside(&initial.nodes);
            if crowded
                && (beside.is_none()
                    || (desired_enabled && super::platform::guarded_attach_active()))
            {
                release_actionable_nodes(&initial.nodes);
                return Err(BrowserRefusal::new(
                    BrowserRefusalCode::BrowserWrongTargetRefused,
                    format!(
                        "the approved {} window has more tabs than its tab strip can show, so no setup tab was opened; \
                         bring the window to the current Space and select one of its first tabs, or close some tabs",
                        descriptor.product_name
                    ),
                ));
            }
            // Under the guarded background attach, the window is made key inside
            // Chrome first, so the New Tab action has no reason to activate it.
            let pressed = if crowded {
                if let Err(error) = crate::tools::invoke_menu::press_menu_item_in_front(
                    pid,
                    window_id,
                    &["Tab", "New Tab to the Right"],
                    // The user may have changed tabs while the window came forward.
                    || {
                        let now = walk_window_controls(pid, window_id);
                        let same = selected_tab_with_room_beside(&now.nodes)
                            .zip(beside)
                            .is_some_and(|(now, before)| is_same_element(now, before));
                        release_actionable_nodes(&now.nodes);
                        same
                    },
                ) {
                    release_actionable_nodes(&initial.nodes);
                    return Err(unclosed_new_tab_refusal(
                        format!(
                            "could not open a tab next to the selected one in {}: {}",
                            descriptor.product_name, error.message
                        ),
                        if error.may_have_pressed {
                            "unknown".into()
                        } else {
                            false.into()
                        },
                        true,
                    ));
                }
                kAXErrorSuccess
            } else if super::platform::guarded_attach_active() {
                with_background_key_window(pid, window_id, || unsafe {
                    perform_action(new_tab as AXUIElementRef, "AXPress")
                })
            } else {
                unsafe { perform_action(new_tab as AXUIElementRef, "AXPress") }
            };
            if pressed != kAXErrorSuccess {
                release_actionable_nodes(&initial.nodes);
                return Err(unclosed_new_tab_refusal(
                    format!(
                        "{}'s exact New Tab action became stale before AXPress",
                        descriptor.product_name
                    ),
                    if press_may_have_landed(pressed) {
                        "unknown".into()
                    } else {
                        false.into()
                    },
                    false,
                ));
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            // The tab can be exposed before its Close button or its selection,
            // and a walk can be cut off, so all of these keep waiting. The
            // button gets only a short grace: closing looks for it again.
            let mut selected_since: Option<Instant> = None;
            let (created, new_tab) = loop {
                let created = walk_window_controls(pid, window_id);
                let new_tab = find_new_tab(&initial.nodes, &created, is_same_element, descriptor);
                let settled = match &new_tab {
                    NewTab::Missing | NewTab::CutOff => false,
                    NewTab::One { tab, close_buttons } => {
                        only_selected_tab(&created.nodes, *tab, is_same_element).is_some()
                            && (!crowded || address_is_empty(&created.nodes))
                            && {
                                let since = *selected_since.get_or_insert_with(Instant::now);
                                !close_buttons.is_empty() || since.elapsed() >= CLOSE_BUTTON_GRACE
                            }
                    }
                    NewTab::Several => true,
                };
                if settled || Instant::now() >= deadline {
                    break (created, new_tab);
                }
                release_actionable_nodes(&created.nodes);
                std::thread::sleep(Duration::from_millis(100));
            };
            release_actionable_nodes(&initial.nodes);
            let unproven = |problem: &str, opened: serde_json::Value| {
                release_actionable_nodes(&created.nodes);
                Err(unclosed_new_tab_refusal(
                    format!("{} {problem}", descriptor.product_name),
                    opened,
                    crowded,
                ))
            };
            let (tab, close_buttons) = match new_tab {
                // A full strip can also show one of the user's tabs that was
                // hidden before, so there the tab must be active and its address
                // empty too. Its name proves nothing: an extension can replace
                // the new-tab page.
                NewTab::One { tab, .. }
                    if crowded
                        && (only_selected_tab(&created.nodes, tab, is_same_element).is_none()
                            || !address_is_empty(&created.nodes)) =>
                {
                    return unproven(
                        "did not show the new tab as its active one",
                        "unknown".into(),
                    )
                }
                NewTab::One { tab, close_buttons } => (tab, close_buttons),
                NewTab::Missing => {
                    return unproven(
                        "did not expose exactly one newly created tab",
                        "unknown".into(),
                    )
                }
                NewTab::CutOff => {
                    return unproven(
                        "exposed a new tab only in a cut-off accessibility walk",
                        true.into(),
                    )
                }
                NewTab::Several => {
                    return unproven("exposed multiple new tab candidates", true.into())
                }
            };
            let close_button = match close_buttons.as_slice() {
                [button] => Some(*button),
                _ => None,
            };
            let setup_tab = SetupTab::new(pid, window_id, tab, close_button);
            let mut handle = SetupUiHandle::new(pid, window_id, descriptor, Some(setup_tab), claim);
            handle.foregrounded_window = crowded;
            if close_buttons.len() > 1 {
                release_actionable_nodes(&created.nodes);
                return Err(handle.abort(
                    pid,
                    window_id,
                    BrowserRefusal::new(
                        BrowserRefusalCode::BrowserWrongTargetRefused,
                        format!(
                            "the newly created {} tab has multiple Close buttons",
                            descriptor.product_name
                        ),
                    ),
                ));
            }
            // The address field setup is about to use belongs to the selected tab.
            if only_selected_tab(&created.nodes, tab, is_same_element).is_none() {
                release_actionable_nodes(&created.nodes);
                return Err(handle.abort(
                    pid,
                    window_id,
                    BrowserRefusal::new(
                        BrowserRefusalCode::BrowserWrongTargetRefused,
                        format!(
                            "the newly created {} tab is not the only selected tab",
                            descriptor.product_name
                        ),
                    ),
                ));
            }
            let omnibox = unique_omnibox(&created.nodes, descriptor);
            let omnibox = match omnibox {
                Ok(element) => element,
                Err(error) => {
                    release_actionable_nodes(&created.nodes);
                    return Err(handle.abort(pid, window_id, error));
                }
            };
            let focused = unsafe { perform_action(omnibox as AXUIElementRef, "AXPress") };
            if focused != kAXErrorSuccess {
                release_actionable_nodes(&created.nodes);
                return Err(handle.abort(
                    pid,
                    window_id,
                    BrowserRefusal::new(
                        BrowserRefusalCode::BrowserWrongTargetRefused,
                        format!(
                            "{}'s exact address field became stale before AXPress",
                            descriptor.product_name
                        ),
                    ),
                ));
            }
            handle.focused_setup_address_field = true;
            let wrote_url = unsafe {
                set_string_attr(omnibox as AXUIElementRef, "AXValue", descriptor.setup_url)
            };
            if wrote_url != kAXErrorSuccess {
                release_actionable_nodes(&created.nodes);
                return Err(handle.abort(
                    pid,
                    window_id,
                    BrowserRefusal::new(
                        BrowserRefusalCode::BrowserWrongTargetRefused,
                        format!(
                            "{}'s exact address field rejected the fixed setup URL",
                            descriptor.product_name
                        ),
                    ),
                ));
            }
            let exact_value = unsafe { copy_string_attr(omnibox as AXUIElementRef, "AXValue") }
                .is_some_and(|value| value.trim().eq_ignore_ascii_case(descriptor.setup_url));
            let can_confirm = created
                .nodes
                .iter()
                .any(|node| node.element_ptr == omnibox && has_action(node, "AXConfirm"));
            let confirmed = can_confirm
                && unsafe { perform_action(omnibox as AXUIElementRef, "AXConfirm") }
                    == kAXErrorSuccess;
            unsafe { CFRetain(omnibox as CFTypeRef) };
            release_actionable_nodes(&created.nodes);
            if !exact_value {
                unsafe { CFRelease(omnibox as CFTypeRef) };
                return Err(handle.abort(
                    pid,
                    window_id,
                    BrowserRefusal::new(
                        BrowserRefusalCode::BrowserWrongTargetRefused,
                        format!(
                            "{}'s exact address field did not retain the fixed setup URL",
                            descriptor.product_name
                        ),
                    ),
                ));
            }
            // The omnibox commits a URL only on real keystrokes. Under the
            // guarded background attach, type it with
            // events routed to Chrome's pid while its window is key inside
            // Chrome only, so Chrome stays in the background.
            let showing_setup_page = || {
                let tree = walk_tree(pid, Some(window_id), None);
                let shown = tree.nodes.iter().any(|node| {
                    node.role == "AXWindow"
                        && node.title.as_deref().is_some_and(|title| {
                            descriptor
                                .page_titles
                                .iter()
                                .any(|page| title.starts_with(page))
                        })
                });
                release_actionable_nodes(&tree.nodes);
                shown
            };
            let typed_in_background = !confirmed
                && super::platform::guarded_attach_active()
                && with_background_key_window(pid, window_id, || {
                    let _ = unsafe { perform_action(omnibox as AXUIElementRef, "AXPress") };
                    let _ = unsafe { set_bool_attr_true(omnibox as AXUIElementRef, "AXFocused") };
                    std::thread::sleep(Duration::from_millis(60));
                    let typed = crate::input::keyboard::press_key(pid, "a", &["cmd"])
                        .and_then(|()| crate::input::keyboard::type_text(pid, descriptor.setup_url))
                        .is_ok()
                        && await_exact_value(
                            || unsafe { copy_string_attr(omnibox as AXUIElementRef, "AXValue") },
                            descriptor.setup_url,
                            TYPED_URL_SETTLE_TIMEOUT,
                            Duration::from_millis(50),
                        )
                        .is_ok();
                    if !typed || crate::input::keyboard::press_key(pid, "return", &[]).is_err() {
                        return false;
                    }
                    let deadline = Instant::now() + Duration::from_millis(3000);
                    while Instant::now() < deadline {
                        if showing_setup_page() {
                            return true;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    false
                });
            if confirmed || typed_in_background {
                unsafe { CFRelease(omnibox as CFTypeRef) };
            } else {
                let deadline = Instant::now() + Duration::from_secs(2);
                let suggestion = loop {
                    let popup = walk_tree(pid, Some(window_id), None);
                    match exact_omnibox_suggestion(&popup.nodes, descriptor) {
                        Ok(Some(element)) => break Ok(Some((popup, element))),
                        Ok(None) if Instant::now() < deadline => {
                            release_actionable_nodes(&popup.nodes);
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        Ok(None) => {
                            release_actionable_nodes(&popup.nodes);
                            break Ok(None);
                        }
                        Err(error) => {
                            release_actionable_nodes(&popup.nodes);
                            break Err(error);
                        }
                    }
                };
                match suggestion {
                    Ok(Some((popup, suggestion))) => {
                        unsafe { CFRelease(omnibox as CFTypeRef) };
                        let navigation =
                            unsafe { perform_action(suggestion as AXUIElementRef, "AXPress") };
                        release_actionable_nodes(&popup.nodes);
                        if navigation != kAXErrorSuccess {
                            return Err(handle.abort(
                                pid,
                                window_id,
                                BrowserRefusal::new(
                                    BrowserRefusalCode::BrowserWrongTargetRefused,
                                    format!(
                                        "{}'s exact fixed-URL suggestion became stale before AXPress",
                                        descriptor.product_name
                                    ),
                                ),
                            ));
                        }
                    }
                    Ok(None) => {
                        handle.foregrounded_window = true;
                        handle.injected_global_input = true;
                        let navigated = crate::input::skylight::with_foreground_assist(
                            pid,
                            window_id,
                            || {
                                std::thread::sleep(Duration::from_millis(60));
                                if crate::apps::frontmost_pid() != Some(pid) {
                                    anyhow::bail!(
                                        "the approved browser lost foreground before setup navigation"
                                    );
                                }
                                let exact_value = unsafe {
                                    copy_string_attr(omnibox as AXUIElementRef, "AXValue")
                                }
                                .is_some_and(|value| {
                                    value.trim().eq_ignore_ascii_case(descriptor.setup_url)
                                });
                                if !exact_value {
                                    anyhow::bail!(
                                        "the exact address field no longer contained the fixed setup URL"
                                    );
                                }
                                let focused = unsafe {
                                    perform_action(omnibox as AXUIElementRef, "AXPress")
                                };
                                if focused != kAXErrorSuccess {
                                    anyhow::bail!(
                                        "the exact address field became stale before setup navigation"
                                    );
                                }
                                let _ = unsafe {
                                    set_bool_attr_true(omnibox as AXUIElementRef, "AXFocused")
                                };
                                std::thread::sleep(Duration::from_millis(60));
                                let focused_element = unsafe { focused_element_of_pid(pid) };
                                let exact_focus = focused_element.is_some_and(|element| {
                                    let matches = is_same_element(element as usize, omnibox);
                                    unsafe { CFRelease(element as CFTypeRef) };
                                    matches
                                });
                                if !exact_focus {
                                    anyhow::bail!(
                                        "the exact address field did not own keyboard focus"
                                    );
                                }
                                crate::input::keyboard::press_key_global(
                                    PromptInput::Refuse,
                                    "a",
                                    &["cmd"],
                                )?;
                                std::thread::sleep(Duration::from_millis(30));
                                crate::input::keyboard::type_text(pid, descriptor.setup_url)?;
                                // The omnibox applies queued keystrokes
                                // asynchronously; a single fixed-delay read
                                // can observe a prefix of the URL. Poll the
                                // exact value within a bound before refusing.
                                let typed = await_exact_value(
                                    || unsafe {
                                        copy_string_attr(omnibox as AXUIElementRef, "AXValue")
                                    },
                                    descriptor.setup_url,
                                    TYPED_URL_SETTLE_TIMEOUT,
                                    Duration::from_millis(50),
                                );
                                if let Err(observed) = typed {
                                    anyhow::bail!(
                                        "trusted setup typing did not retain the fixed URL (observed {} of {} characters)",
                                        observed.map_or(0, |value| value.trim().chars().count()),
                                        descriptor.setup_url.chars().count()
                                    );
                                }
                                crate::input::keyboard::press_key_global(
                                    PromptInput::Refuse,
                                    "return",
                                    &[],
                                )?;
                                // Chromium does not build a page that is
                                // covered, so the front goes back only once
                                // the checkbox is there.
                                if super::platform::guarded_attach_active() {
                                    std::thread::sleep(Duration::from_millis(100));
                                } else {
                                    await_setup_checkbox(pid, window_id, descriptor, None);
                                }
                                Ok(())
                            },
                        )
                        .and_then(|fronted| {
                            if fronted {
                                Ok(())
                            } else {
                                Err(anyhow::anyhow!(
                                    "the bounded setup foreground assist was unavailable"
                                ))
                            }
                        });
                        unsafe { CFRelease(omnibox as CFTypeRef) };
                        if let Err(error) = navigated {
                            return Err(handle.abort(
                                pid,
                                window_id,
                                BrowserRefusal::new(
                                    BrowserRefusalCode::BrowserWrongTargetRefused,
                                    format!(
                                        "could not navigate the exact approved {} setup tab: {error}",
                                        descriptor.product_name
                                    ),
                                ),
                            ));
                        }
                    }
                    Err(error) => {
                        unsafe { CFRelease(omnibox as CFTypeRef) };
                        return Err(handle.abort(pid, window_id, error));
                    }
                }
            }
            handle.setup_navigation_committed = true;
            handle
        }
        Err(error) => {
            release_actionable_nodes(&initial.nodes);
            return Err(error);
        }
    };
    if !handle.opened_setup_page {
        release_actionable_nodes(&initial.nodes);
    }

    let mut deadline = Instant::now() + EXISTING_PROFILE_SETUP_READY_TIMEOUT;
    let mut fronted_waits = 0;
    let waiting_since = Instant::now();
    loop {
        let mut fallback_error = None;
        let mut tree = walk_tree(pid, Some(window_id), None);
        if super::platform::guarded_attach_active()
            && !tree.nodes.iter().any(|node| node.role == "AXCheckBox")
        {
            // A page loaded while Chrome is on another Space can be missing
            // from the window-scoped walk; the application walk reaches it.
            let app_tree = walk_tree(pid, None, None);
            if app_tree.nodes.iter().any(|node| node.role == "AXCheckBox") {
                release_actionable_nodes(&tree.nodes);
                tree = app_tree;
            } else {
                release_actionable_nodes(&app_tree.nodes);
            }
        }
        let checkbox = exact_setup_checkbox(&tree, descriptor);
        match checkbox {
            Ok(Some(element)) => {
                let value = unsafe { copy_binary_attr(element as AXUIElementRef, "AXValue") };
                match checkbox_state(value) {
                    Ok(state) if (state == CheckboxState::On) == desired_enabled => {
                        if desired_enabled
                            && (handle.enable_attempted
                                || handle.remote_debugging_mutation_possible)
                        {
                            handle.enabled_remote_debugging = true;
                        } else if !desired_enabled {
                            handle.enabled_remote_debugging = false;
                            handle.remote_debugging_mutation_possible = false;
                        }
                        release_actionable_nodes(&tree.nodes);
                        return Ok(handle);
                    }
                    Ok(_) => {
                        if !handle.enable_attempted {
                            handle.enable_attempted = true;
                            handle.remote_debugging_mutation_possible = true;
                            let pressed =
                                unsafe { perform_action(element as AXUIElementRef, "AXPress") };
                            release_actionable_nodes(&tree.nodes);
                            if pressed != kAXErrorSuccess {
                                return Err(handle.abort(pid, window_id, BrowserRefusal::new(
                                    BrowserRefusalCode::BrowserWrongTargetRefused,
                                    "the exact remote-debugging checkbox became stale before AXPress",
                                )));
                            }
                            // Its new state needs time, and front turns, of its
                            // own. This happens once, so the wait stays bounded.
                            deadline = deadline.max(Instant::now() + Duration::from_secs(6));
                            fronted_waits = 0;
                            continue;
                        }

                        if descriptor.product == BrowserProduct::MicrosoftEdge
                            && !handle.trusted_checkbox_fallback_attempted
                        {
                            let center =
                                unsafe { element_screen_center(element as AXUIElementRef) };
                            handle.trusted_checkbox_fallback_attempted = true;
                            release_actionable_nodes(&tree.nodes);
                            let Some((x, y)) = center else {
                                return Err(handle.abort(
                                    pid,
                                    window_id,
                                    BrowserRefusal::new(
                                        BrowserRefusalCode::BrowserWrongTargetRefused,
                                        "the exact remote-debugging checkbox had no stable screen center",
                                    ),
                                ));
                            };
                            handle.foregrounded_window = true;
                            handle.injected_global_input = true;
                            let clicked = crate::input::skylight::with_foreground_assist(
                                pid,
                                window_id,
                                || {
                                    std::thread::sleep(Duration::from_millis(60));
                                    if crate::apps::frontmost_pid() != Some(pid) {
                                        anyhow::bail!(
                                            "the approved browser lost foreground before the setup click"
                                        );
                                    }
                                    crate::input::mouse::click_at_xy_desktop_preserving_cursor(
                                        PromptInput::Refuse,
                                        x,
                                        y,
                                    )?;
                                    std::thread::sleep(Duration::from_millis(60));
                                    Ok(())
                                },
                            )
                            .and_then(|fronted| {
                                if fronted {
                                    Ok(())
                                } else {
                                    Err(anyhow::anyhow!(
                                        "the bounded Microsoft Edge foreground assist was unavailable"
                                    ))
                                }
                            });
                            if let Err(error) = clicked {
                                return Err(handle.abort(
                                    pid,
                                    window_id,
                                    BrowserRefusal::new(
                                        BrowserRefusalCode::BrowserWrongTargetRefused,
                                        format!(
                                            "could not toggle the exact Microsoft Edge remote-debugging checkbox: {error}"
                                        ),
                                    ),
                                ));
                            }
                            continue;
                        }

                        release_actionable_nodes(&tree.nodes);
                    }
                    Err(error) => {
                        release_actionable_nodes(&tree.nodes);
                        return Err(handle.abort(pid, window_id, error));
                    }
                }
            }
            Ok(None) => match exact_pixel_setup_checkbox(
                pid,
                &tree,
                window_id,
                descriptor,
                handle.setup_navigation_committed,
            ) {
                Ok(Some(checkbox)) if (checkbox.state == CheckboxState::On) == desired_enabled => {
                    handle.used_bounded_pixel_fallback = true;
                    if handle
                        .pixel_checkbox
                        .is_some_and(|original| !original.same_control_as(checkbox, 3.0))
                    {
                        release_actionable_nodes(&tree.nodes);
                        return Err(handle.abort(
                            pid,
                            window_id,
                            BrowserRefusal::new(
                                BrowserRefusalCode::BrowserWrongTargetRefused,
                                format!(
                                    "the exact {} remote-debugging checkbox changed identity after the setup click",
                                    descriptor.product_name
                                ),
                            ),
                        ));
                    }
                    if desired_enabled && handle.remote_debugging_mutation_possible {
                        handle.enabled_remote_debugging = true;
                    } else if !desired_enabled {
                        handle.enabled_remote_debugging = false;
                        handle.remote_debugging_mutation_possible = false;
                    }
                    release_actionable_nodes(&tree.nodes);
                    return Ok(handle);
                }
                Ok(Some(checkbox))
                    if pixel_checkbox_click_allowed(
                        handle.pixel_checkbox_attempts,
                        handle.last_pixel_checkbox_attempt,
                        Instant::now(),
                        handle.pixel_checkbox,
                        checkbox,
                    ) =>
                {
                    handle.pixel_checkbox_attempts += 1;
                    handle.last_pixel_checkbox_attempt = Some(Instant::now());
                    handle.remote_debugging_mutation_possible = true;
                    handle.pixel_checkbox.get_or_insert(checkbox);
                    handle.used_bounded_pixel_fallback = true;
                    release_actionable_nodes(&tree.nodes);
                    handle.injected_global_input = true;
                    match press_pixel_checkbox(
                        pid,
                        window_id,
                        checkbox,
                        descriptor,
                        handle.setup_navigation_committed,
                    ) {
                        Ok(fronted) => handle.foregrounded_window |= fronted,
                        Err(error) => {
                            return Err(handle.abort(
                                pid,
                                window_id,
                                BrowserRefusal::new(
                                    BrowserRefusalCode::BrowserWrongTargetRefused,
                                    format!(
                                        "could not toggle the exact {} remote-debugging checkbox: {error}",
                                        descriptor.product_name
                                    ),
                                ),
                            ));
                        }
                    }
                    continue;
                }
                Ok(Some(_)) | Ok(None) => release_actionable_nodes(&tree.nodes),
                // The fallback only looked. The page can expose its checkbox a
                // moment after its address and title, so that is no reason to
                // stop waiting for it, unless a click went out already.
                Err(error) if handle.pixel_checkbox.is_none() => {
                    release_actionable_nodes(&tree.nodes);
                    fallback_error = Some(error);
                }
                Err(error) => {
                    release_actionable_nodes(&tree.nodes);
                    return Err(handle.abort(pid, window_id, error));
                }
            },
            Err(error) => {
                release_actionable_nodes(&tree.nodes);
                return Err(handle.abort(pid, window_id, error));
            }
        }
        if Instant::now() >= deadline {
            let error = fallback_error.unwrap_or_else(|| {
                BrowserRefusal::new(
                    BrowserRefusalCode::BrowserWrongTargetRefused,
                    format!(
                        "the exact {} remote-debugging setup page did not become ready",
                        descriptor.product_name
                    ),
                )
            });
            return Err(handle.abort(pid, window_id, error));
        }
        // Another app can cover the window before the page or its new state is
        // there, and a covered page never gets further.
        if fronted_waits < FRONTED_WAITS
            && waiting_since.elapsed() >= Duration::from_secs(1)
            && !super::platform::guarded_attach_active()
        {
            fronted_waits += 1;
            handle.foregrounded_window = true;
            let wanted = handle.enable_attempted.then_some(desired_enabled);
            let _ = crate::tools::invoke_menu::with_exact_window_in_front(pid, window_id, || {
                await_setup_checkbox(pid, window_id, descriptor, wanted);
                Ok(())
            });
            continue;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// How long a page that was covered gets to show its current state.
const PAGE_REFRESH: Duration = Duration::from_millis(700);

/// How often one wait for the setup page brings its window forward.
const FRONTED_WAITS: u32 = 2;

/// Wait, at most four seconds, until the setup page shows its checkbox, in the
/// `wanted` state if one is given. The caller holds the window in front.
fn await_setup_checkbox(
    pid: i32,
    window_id: u32,
    descriptor: &BrowserSetupDescriptor,
    wanted: Option<bool>,
) {
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let tree = walk_tree(pid, Some(window_id), None);
        let ready = matches!(
            exact_setup_checkbox(&tree, descriptor),
            Ok(Some(checkbox)) if wanted.is_none_or(|wanted| {
                (unsafe { copy_binary_attr(checkbox as AXUIElementRef, "AXValue") }) == Some(wanted)
            })
        );
        release_actionable_nodes(&tree.nodes);
        if ready || Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn enable(
    pid: i32,
    window_id: u32,
    descriptor: &'static BrowserSetupDescriptor,
) -> Result<SetupUiHandle, BrowserRefusal> {
    let claim = BrowserClaim::take(pid)?;
    with_menus_collapsed(true, || {
        set_remote_debugging(pid, window_id, descriptor, true, Some(claim))
    })
}

pub fn disable(
    pid: i32,
    window_id: u32,
    descriptor: &'static BrowserSetupDescriptor,
) -> Result<bool, BrowserRefusal> {
    let handle = with_menus_collapsed(true, || {
        set_remote_debugging(pid, window_id, descriptor, false, None)
    })?;
    // Unticking is confirmed by now, so the page can go. A tab left open is not
    // an error: a retry would only open another one.
    Ok(handle.close_for_success())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cua_driver_core::browser::{existing_profile_setup_descriptor, BrowserProduct};

    fn chrome() -> &'static BrowserSetupDescriptor {
        existing_profile_setup_descriptor(BrowserProduct::GoogleChrome).unwrap()
    }

    fn node(role: &str, title: Option<&str>, value: Option<&str>, actions: &[&str]) -> AXNode {
        AXNode {
            element_index: (!actions.is_empty()).then_some(0),
            role: role.to_owned(),
            title: title.map(str::to_owned),
            value: value.map(str::to_owned),
            description: None,
            placeholder: None,
            subrole: None,
            identifier: None,
            help: None,
            actions: actions.iter().map(|value| (*value).to_owned()).collect(),
            element_ptr: 7,
            depth: 0,
            parent_element_index: None,
            frame: None,
            value_state: None,
            value_description: None,
            min_value: None,
            max_value: None,
            enabled: None,
            selected: None,
            in_web_content: false,
        }
    }

    fn tree_node(role: &str, title: Option<&str>, pointer: usize, depth: usize) -> AXNode {
        let mut node = node(role, title, None, &["AXPress"]);
        node.element_ptr = pointer;
        node.depth = depth;
        node
    }

    fn tree(nodes: Vec<AXNode>) -> TreeWalkResult {
        TreeWalkResult {
            tree_markdown: String::new(),
            nodes,
            truncated: false,
            depth_truncated: false,
            walk: cua_driver_core::walk_budget::WalkBudget::nodes_only(0).outcome(),
            window_scope: Some(crate::ax::WindowScope::Matched),
        }
    }

    struct ApplicationElement(AXUIElementRef);

    impl ApplicationElement {
        fn new(pid: i32) -> Self {
            Self(unsafe { crate::ax::bindings::AXUIElementCreateApplication(pid) })
        }
    }

    impl Drop for ApplicationElement {
        fn drop(&mut self) {
            unsafe { CFRelease(self.0 as CFTypeRef) };
        }
    }

    #[test]
    fn new_tab_button_accepts_repeated_accessibility_identity() {
        let elements = (0..4)
            .map(|_| ApplicationElement::new(std::process::id() as i32))
            .collect::<Vec<_>>();
        let nodes = elements
            .iter()
            .map(|element| tree_node("AXButton", Some("New Tab"), element.0 as usize, 1))
            .collect::<Vec<_>>();

        assert_eq!(
            new_tab_button(&nodes, chrome()).unwrap(),
            elements[0].0 as usize
        );
    }

    #[test]
    fn new_tab_button_refuses_distinct_identities_at_the_same_frame() {
        let first = ApplicationElement::new(std::process::id() as i32);
        let second = ApplicationElement::new(std::process::id() as i32 + 1);
        let mut nodes = vec![
            tree_node("AXButton", Some("New Tab"), first.0 as usize, 1),
            tree_node("AXButton", Some("New Tab"), second.0 as usize, 1),
        ];
        for node in &mut nodes {
            node.frame = Some([1628.0, 35.0, 28.0, 41.0]);
        }
        assert_eq!(nodes[0].frame, nodes[1].frame);
        assert_eq!(
            new_tab_button(&nodes, chrome()).unwrap_err().code,
            BrowserRefusalCode::BrowserWrongTargetRefused
        );
    }

    #[test]
    fn unretained_nodes_are_never_collapsed() {
        // Nodes without an element_index carry pointers the walker already
        // released; they must not be compared, even at the same address.
        let mut first = tree_node("AXButton", Some("New Tab"), 7, 1);
        let mut second = tree_node("AXButton", Some("New Tab"), 7, 1);
        first.element_index = None;
        second.element_index = None;
        let nodes = [first, second];
        let distinct = distinct_elements(nodes.iter().enumerate(), |_, _| {
            panic!("released pointers must not reach CFEqual")
        });
        assert_eq!(distinct.len(), 2);
    }

    #[test]
    fn new_tab_button_requires_an_exact_actionable_match() {
        let nodes = vec![
            node("AXButton", Some("New Tab"), None, &[]),
            node("AXRadioButton", Some("New Tab"), None, &["AXPress"]),
            node("AXButton", Some("New Tab preview"), None, &["AXPress"]),
        ];
        assert_eq!(
            new_tab_button(&nodes, chrome()).unwrap_err().code,
            BrowserRefusalCode::BrowserWrongTargetRefused
        );
    }

    #[test]
    fn actionable_selectors_collapse_only_repeated_accessibility_identities() {
        let first = ApplicationElement::new(std::process::id() as i32);
        let repeated = ApplicationElement::new(std::process::id() as i32);
        let distinct = ApplicationElement::new(std::process::id() as i32 + 1);
        for (role, label) in [
            ("AXCheckBox", chrome().checkbox_label),
            ("AXTextField", "Address and search bar"),
        ] {
            let mut nodes = vec![
                tree_node(role, Some(label), first.0 as usize, 1),
                tree_node(role, Some(label), repeated.0 as usize, 1),
            ];
            assert_eq!(
                unique_actionable(&nodes, role, label, "AXPress").unwrap(),
                Some(first.0 as usize)
            );
            nodes.push(tree_node(role, Some(label), distinct.0 as usize, 1));
            assert_eq!(
                unique_actionable(&nodes, role, label, "AXPress")
                    .unwrap_err()
                    .code,
                BrowserRefusalCode::BrowserWrongTargetRefused
            );
        }
    }

    #[test]
    fn native_setup_proof_counts_identities_not_repeated_entries() {
        let first = ApplicationElement::new(std::process::id() as i32);
        let repeated = ApplicationElement::new(std::process::id() as i32);
        let distinct = ApplicationElement::new(std::process::id() as i32 + 1);
        let mut omnibox = tree_node(
            "AXTextField",
            Some("Address and search bar"),
            first.0 as usize,
            1,
        );
        omnibox.value = Some(chrome().setup_url.into());
        let mut repeated_omnibox = omnibox.clone();
        repeated_omnibox.element_ptr = repeated.0 as usize;
        let mut tab = tree_node(
            "AXRadioButton",
            Some(chrome().page_titles[0]),
            first.0 as usize,
            1,
        );
        tab.selected = Some(true);
        let mut repeated_tab = tab.clone();
        repeated_tab.element_ptr = repeated.0 as usize;
        let mut nodes = vec![omnibox, repeated_omnibox, tab.clone(), repeated_tab];
        assert!(native_setup_page_proven(&nodes, chrome()));
        tab.element_ptr = distinct.0 as usize;
        nodes.push(tab);
        assert!(!native_setup_page_proven(&nodes, chrome()));
    }

    #[test]
    fn checkbox_requires_exact_internal_page_proof() {
        let nodes = vec![
            node("AXWebArea", Some(chrome().page_titles[0]), None, &[]),
            node("AXHeading", Some(chrome().page_heading), None, &[]),
            node(
                "AXTextField",
                Some("Address and search bar"),
                Some(chrome().setup_url),
                &["AXPress"],
            ),
            node(
                "AXCheckBox",
                Some(chrome().checkbox_label),
                None,
                &["AXPress"],
            ),
        ];
        assert_eq!(
            exact_setup_checkbox(&tree(nodes.clone()), chrome()).unwrap(),
            Some(7)
        );

        let mut wrong_url = nodes.clone();
        wrong_url[2].value = Some("https://example.test/".to_owned());
        assert_eq!(
            exact_setup_checkbox(&tree(wrong_url), chrome()).unwrap(),
            None
        );
    }

    #[test]
    fn checkbox_matcher_refuses_ambiguity() {
        let first = ApplicationElement::new(std::process::id() as i32);
        let second = ApplicationElement::new(std::process::id() as i32 + 1);
        let mut nodes = vec![
            node("AXWebArea", Some(chrome().page_titles[0]), None, &[]),
            node("AXHeading", Some(chrome().page_heading), None, &[]),
            node(
                "AXTextField",
                Some("Address and search bar"),
                Some(chrome().setup_url),
                &["AXPress"],
            ),
            node(
                "AXCheckBox",
                Some(chrome().checkbox_label),
                None,
                &["AXPress"],
            ),
            node(
                "AXCheckBox",
                Some(chrome().checkbox_label),
                None,
                &["AXPress"],
            ),
        ];
        nodes[3].element_ptr = first.0 as usize;
        nodes[4].element_ptr = second.0 as usize;
        assert_eq!(
            exact_setup_checkbox(&tree(nodes), chrome())
                .unwrap_err()
                .code,
            BrowserRefusalCode::BrowserWrongTargetRefused
        );
    }

    #[test]
    fn typed_setup_url_is_confirmed_after_late_keystrokes_but_never_a_different_value() {
        let url = "edge://inspect/#remote-debugging";
        let mut reads = ["edge://ins", "edge://inspect/#remote", url].into_iter();
        assert_eq!(
            await_exact_value(
                || reads.next().map(str::to_owned),
                url,
                Duration::from_secs(1),
                Duration::from_millis(1),
            ),
            Ok(())
        );
        assert_eq!(
            await_exact_value(
                || Some(format!("{url}x")),
                url,
                Duration::from_millis(20),
                Duration::from_millis(1),
            ),
            Err(Some(format!("{url}x")))
        );
        assert!(TYPED_URL_SETTLE_TIMEOUT < EXISTING_PROFILE_SETUP_READY_TIMEOUT);
    }

    #[test]
    fn setup_tab_proof_survives_chromium_status_suffixes_only() {
        // Hosted macOS Chrome 153 renamed the selected setup tab a few seconds
        // after load, while the local-network alert delayed confirmation
        // (#4121). The exact-name proof then never matched again.
        let omnibox = node(
            "AXTextField",
            Some("Address and search bar"),
            Some(chrome().setup_url),
            &["AXPress"],
        );
        let tab_named = |name: &str| {
            let mut tab = node("AXRadioButton", None, Some("1"), &["AXPress"]);
            tab.description = Some(name.to_owned());
            tab.selected = Some(true);
            tab
        };
        let title = chrome().page_titles[0];
        for name in [
            title.to_owned(),
            format!("{title} - Memory usage - 38.3 MB"),
            format!("{title} - Speicherverbrauch – 38,3 MB"),
        ] {
            assert!(
                native_setup_page_proven(&[omnibox.clone(), tab_named(&name)], chrome()),
                "{name:?} must still prove the selected setup tab"
            );
        }
        for name in [
            format!("{title}X"),
            format!("{title}- Memory usage"),
            format!("Other {title}"),
            format!("x - {title}"),
        ] {
            assert!(
                !native_setup_page_proven(&[omnibox.clone(), tab_named(&name)], chrome()),
                "{name:?} must not prove the selected setup tab"
            );
        }
    }

    #[test]
    fn pixel_fallback_requires_exact_url_and_selected_internal_tab() {
        let omnibox = node(
            "AXTextField",
            Some("Address and search bar"),
            Some(chrome().setup_url),
            &["AXPress"],
        );
        let mut selected_tab = node(
            "AXRadioButton",
            Some(chrome().page_titles[0]),
            Some("1"),
            &["AXPress"],
        );
        selected_tab.selected = Some(true);
        assert!(native_setup_page_proven(
            &[omnibox.clone(), selected_tab.clone()],
            chrome()
        ));

        selected_tab.selected = Some(false);
        assert!(!native_setup_page_proven(
            &[omnibox.clone(), selected_tab],
            chrome()
        ));
        let mut wrong_url = omnibox;
        wrong_url.value = Some("https://example.test/".to_owned());
        assert!(!native_setup_page_proven(&[wrong_url], chrome()));

        let mut popup = node("AXWebArea", Some("Omnibox Popup"), None, &[]);
        popup.depth = 1;
        assert!(!native_setup_page_proven(
            &[
                node(
                    "AXTextField",
                    Some("Address and search bar"),
                    Some(chrome().setup_url),
                    &["AXPress"],
                ),
                {
                    let mut tab = node(
                        "AXRadioButton",
                        Some(chrome().page_titles[0]),
                        Some("1"),
                        &["AXPress"],
                    );
                    tab.selected = Some(true);
                    tab
                },
                popup,
            ],
            chrome()
        ));
    }

    #[test]
    fn pixel_fallback_requires_committed_navigation_and_complete_ax_proof() {
        let truncated = TreeWalkResult {
            tree_markdown: String::new(),
            nodes: Vec::new(),
            truncated: true,
            depth_truncated: false,
            walk: cua_driver_core::walk_budget::WalkOutcome::timed_out(
                1000,
                std::time::Duration::from_millis(1000),
            ),
            window_scope: Some(crate::ax::WindowScope::Matched),
        };
        assert!(
            exact_pixel_setup_checkbox(0, &truncated, 0, chrome(), false)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            exact_pixel_setup_checkbox(0, &truncated, 0, chrome(), true)
                .unwrap_err()
                .code,
            BrowserRefusalCode::BrowserWrongTargetRefused
        );
        assert_eq!(
            exact_setup_checkbox(&truncated, chrome()).unwrap_err().code,
            BrowserRefusalCode::BrowserWrongTargetRefused
        );
    }

    #[test]
    fn only_the_setup_url_in_the_omnibox_makes_the_page_part_of_the_proof() {
        let omnibox = |url: &str| {
            node(
                "AXTextField",
                Some("Address and search bar"),
                Some(url),
                &["AXPress"],
            )
        };
        assert!(omnibox_reads_setup_url(
            &[omnibox(" CHROME://inspect/#remote-debugging ")],
            chrome()
        ));
        assert!(!omnibox_reads_setup_url(
            &[
                omnibox("https://example.com/"),
                node(
                    "AXWebArea",
                    Some("Inspect with Chrome Developer Tools"),
                    None,
                    &[]
                )
            ],
            chrome()
        ));
        assert!(!omnibox_reads_setup_url(&[], chrome()));
    }

    #[test]
    fn pixel_checkbox_detector_distinguishes_off_and_on() {
        let mut unchecked =
            image::RgbaImage::from_pixel(400, 250, image::Rgba([255, 255, 255, 255]));
        for coordinate in 100..=112 {
            unchecked.put_pixel(coordinate, 80, image::Rgba([120, 120, 120, 255]));
            unchecked.put_pixel(coordinate, 92, image::Rgba([120, 120, 120, 255]));
            unchecked.put_pixel(100, coordinate - 20, image::Rgba([120, 120, 120, 255]));
            unchecked.put_pixel(112, coordinate - 20, image::Rgba([120, 120, 120, 255]));
        }
        assert_eq!(
            detect_checkbox_pixels(&unchecked, (50, 50, 200, 150), 1.0),
            vec![(106, 86, CheckboxState::Off)]
        );

        let mut checked = image::RgbaImage::from_pixel(400, 250, image::Rgba([255, 255, 255, 255]));
        for y in 80..=92 {
            for x in 100..=112 {
                checked.put_pixel(x, y, image::Rgba([26, 115, 232, 255]));
            }
        }
        checked.put_pixel(104, 86, image::Rgba([255, 255, 255, 255]));
        checked.put_pixel(105, 87, image::Rgba([255, 255, 255, 255]));
        checked.put_pixel(106, 86, image::Rgba([255, 255, 255, 255]));
        assert_eq!(
            detect_checkbox_pixels(&checked, (50, 50, 200, 150), 1.0),
            vec![(106, 86, CheckboxState::On)]
        );
    }

    #[test]
    fn pixel_checkbox_detector_refuses_non_square_noise() {
        let mut image = image::RgbaImage::from_pixel(400, 250, image::Rgba([255, 255, 255, 255]));
        for x in 80..=180 {
            image.put_pixel(x, 90, image::Rgba([120, 120, 120, 255]));
        }
        assert!(detect_checkbox_pixels(&image, (50, 50, 200, 150), 1.0).is_empty());
    }

    #[test]
    fn pixel_checkbox_detector_rejects_square_text_glyphs() {
        let mut image = image::RgbaImage::from_pixel(400, 250, image::Rgba([255, 255, 255, 255]));
        for x in 100..=112 {
            image.put_pixel(x, 80, image::Rgba([120, 120, 120, 255]));
            image.put_pixel(x, 92, image::Rgba([120, 120, 120, 255]));
            image.put_pixel(100, x - 20, image::Rgba([120, 120, 120, 255]));
            image.put_pixel(112, x - 20, image::Rgba([120, 120, 120, 255]));
        }

        // One connected square-ish text glyph has an empty center and enough
        // perimeter to pass the detector's pre-existing size, density, and
        // state filters, but it does not have four substantially occupied
        // straight edges.
        for (x, y) in [
            (144, 80),
            (145, 80),
            (146, 80),
            (142, 81),
            (143, 81),
            (141, 82),
            (140, 83),
            (140, 84),
            (140, 85),
            (140, 86),
            (140, 87),
            (141, 88),
            (142, 89),
            (143, 89),
            (144, 90),
            (145, 90),
            (146, 90),
            (147, 89),
            (148, 89),
            (149, 88),
            (150, 87),
            (150, 86),
            (150, 85),
            (150, 84),
            (150, 83),
            (149, 82),
            (148, 81),
            (147, 81),
        ] {
            image.put_pixel(x, y, image::Rgba([120, 120, 120, 255]));
        }

        assert!(detect_checkbox_pixels(&image, (130, 70, 170, 110), 1.0).is_empty());
        assert_eq!(
            detect_checkbox_pixels(&image, (50, 50, 200, 150), 1.0),
            vec![(106, 86, CheckboxState::Off)]
        );
    }

    #[test]
    fn pixel_checkbox_detector_accepts_rounded_antialiased_outlines() {
        fn rounded_outline(
            image: &mut image::RgbaImage,
            left: u32,
            top: u32,
            side: u32,
            radius: u32,
            border: image::Rgba<u8>,
            antialias: image::Rgba<u8>,
        ) {
            let right = left + side - 1;
            let bottom = top + side - 1;
            for offset in radius..side - radius {
                image.put_pixel(left + offset, top, border);
                image.put_pixel(left + offset, bottom, border);
                image.put_pixel(left, top + offset, border);
                image.put_pixel(right, top + offset, border);
            }
            for offset in 1..radius {
                image.put_pixel(left + radius - offset, top + offset, border);
                image.put_pixel(right - radius + offset, top + offset, border);
                image.put_pixel(left + radius - offset, bottom - offset, border);
                image.put_pixel(right - radius + offset, bottom - offset, border);
            }
            for (x, y) in [
                (left + radius - 1, top),
                (right - radius + 1, top),
                (left + radius - 1, bottom),
                (right - radius + 1, bottom),
            ] {
                image.put_pixel(x, y, antialias);
            }
        }

        let mut light = image::RgbaImage::from_pixel(400, 250, image::Rgba([255, 255, 255, 255]));
        rounded_outline(
            &mut light,
            100,
            80,
            13,
            2,
            image::Rgba([120, 120, 120, 255]),
            image::Rgba([238, 238, 238, 255]),
        );
        assert_eq!(
            detect_checkbox_pixels(&light, (50, 50, 200, 150), 1.0),
            vec![(106, 86, CheckboxState::Off)]
        );

        let mut retina = image::RgbaImage::from_pixel(600, 400, image::Rgba([32, 33, 36, 255]));
        rounded_outline(
            &mut retina,
            100,
            120,
            26,
            4,
            image::Rgba([154, 160, 166, 255]),
            image::Rgba([55, 56, 59, 255]),
        );
        assert_eq!(
            detect_checkbox_pixels(&retina, (50, 80, 250, 220), 2.0),
            vec![(112, 132, CheckboxState::Off)]
        );
    }

    #[test]
    fn pixel_checkbox_detector_preserves_ambiguity() {
        let mut image = image::RgbaImage::from_pixel(400, 250, image::Rgba([255, 255, 255, 255]));
        for left in [80, 140] {
            for coordinate in 0..=12 {
                image.put_pixel(left + coordinate, 80, image::Rgba([120, 120, 120, 255]));
                image.put_pixel(left + coordinate, 92, image::Rgba([120, 120, 120, 255]));
                image.put_pixel(left, 80 + coordinate, image::Rgba([120, 120, 120, 255]));
                image.put_pixel(
                    left + 12,
                    80 + coordinate,
                    image::Rgba([120, 120, 120, 255]),
                );
            }
        }
        assert_eq!(
            detect_checkbox_pixels(&image, (50, 50, 200, 150), 1.0).len(),
            2
        );
    }

    #[test]
    fn pixel_checkbox_detector_supports_retina_dark_mode_and_focus_ring() {
        let mut retina = image::RgbaImage::from_pixel(600, 400, image::Rgba([32, 33, 36, 255]));
        for coordinate in 0..=25 {
            retina.put_pixel(100 + coordinate, 120, image::Rgba([154, 160, 166, 255]));
            retina.put_pixel(100 + coordinate, 145, image::Rgba([154, 160, 166, 255]));
            retina.put_pixel(100, 120 + coordinate, image::Rgba([154, 160, 166, 255]));
            retina.put_pixel(125, 120 + coordinate, image::Rgba([154, 160, 166, 255]));
        }
        assert_eq!(
            detect_checkbox_pixels(&retina, (50, 80, 250, 220), 2.0),
            vec![(112, 132, CheckboxState::Off)]
        );

        let mut focused = image::RgbaImage::from_pixel(400, 250, image::Rgba([255, 255, 255, 255]));
        for coordinate in 0..=16 {
            focused.put_pixel(98 + coordinate, 78, image::Rgba([120, 120, 120, 255]));
            focused.put_pixel(98 + coordinate, 94, image::Rgba([120, 120, 120, 255]));
            focused.put_pixel(98, 78 + coordinate, image::Rgba([120, 120, 120, 255]));
            focused.put_pixel(114, 78 + coordinate, image::Rgba([120, 120, 120, 255]));
        }
        assert_eq!(
            detect_checkbox_pixels(&focused, (50, 50, 200, 150), 1.0),
            vec![(106, 86, CheckboxState::Off)]
        );
    }

    #[test]
    fn pixel_checkbox_detector_enforces_bounded_zoom_geometry() {
        fn outlined_box(side: u32) -> image::RgbaImage {
            let mut image =
                image::RgbaImage::from_pixel(100, 100, image::Rgba([255, 255, 255, 255]));
            for coordinate in 0..side {
                image.put_pixel(20 + coordinate, 20, image::Rgba([120, 120, 120, 255]));
                image.put_pixel(
                    20 + coordinate,
                    20 + side - 1,
                    image::Rgba([120, 120, 120, 255]),
                );
                image.put_pixel(20, 20 + coordinate, image::Rgba([120, 120, 120, 255]));
                image.put_pixel(
                    20 + side - 1,
                    20 + coordinate,
                    image::Rgba([120, 120, 120, 255]),
                );
            }
            image
        }

        assert_eq!(
            detect_checkbox_pixels(&outlined_box(20), (0, 0, 100, 100), 1.0).len(),
            1
        );
        assert!(detect_checkbox_pixels(&outlined_box(6), (0, 0, 100, 100), 1.0).is_empty());
        assert!(detect_checkbox_pixels(&outlined_box(40), (0, 0, 100, 100), 1.0).is_empty());
    }

    #[test]
    fn setup_geometry_validates_scale_and_round_trips_retina_coordinates() {
        let frame = [-100.0, 50.0, 400.0, 250.0];
        let omnibox = [-90.0, 60.0, 380.0, 30.0];
        let geometry = setup_geometry(frame, omnibox, (800, 500)).unwrap();
        assert_eq!(geometry.scale_x, 2.0);
        assert_eq!(geometry.scale_y, 2.0);
        assert_eq!(geometry.search, (120, 140, 320, 380));
        assert_eq!(
            pixel_to_screen(frame, (212, 172), geometry),
            (6.0, 136.0, 106.0, 86.0)
        );

        assert!(setup_geometry(frame, omnibox, (800, 400)).is_err());
        assert!(setup_geometry([0.0, 0.0, 0.0, 250.0], omnibox, (800, 500)).is_err());
        assert!(setup_geometry(frame, omnibox, (200, 125)).is_ok());
        assert!(setup_geometry(frame, [-110.0, 60.0, 380.0, 30.0], (800, 500)).is_err());
        assert!(setup_geometry(frame, [-90.0, 290.0, 380.0, 30.0], (800, 500)).is_err());
    }

    #[test]
    fn unique_pixel_checkbox_preserves_ambiguity_and_control_identity() {
        let geometry = SetupGeometry {
            search: (0, 0, 400, 250),
            scale_x: 1.0,
            scale_y: 1.0,
        };
        assert!(
            unique_pixel_checkbox(&[], [0.0, 0.0, 400.0, 250.0], geometry, chrome())
                .unwrap()
                .is_none()
        );
        assert_eq!(
            unique_pixel_checkbox(
                &[(106, 86, CheckboxState::Off), (166, 86, CheckboxState::On)],
                [0.0, 0.0, 400.0, 250.0],
                geometry,
                chrome(),
            )
            .unwrap_err()
            .code,
            BrowserRefusalCode::BrowserWrongTargetRefused
        );
        let original = unique_pixel_checkbox(
            &[(106, 86, CheckboxState::Off)],
            [0.0, 0.0, 400.0, 250.0],
            geometry,
            chrome(),
        )
        .unwrap()
        .unwrap();
        let wrong_on = unique_pixel_checkbox(
            &[(130, 86, CheckboxState::On)],
            [0.0, 0.0, 400.0, 250.0],
            geometry,
            chrome(),
        )
        .unwrap()
        .unwrap();
        assert!(!original.same_control_as(wrong_on, 3.0));
    }

    #[test]
    fn pixel_control_correspondence_and_mutation_accounting_fail_closed() {
        let original = PixelCheckbox {
            screen_x: 106.0,
            screen_y: 136.0,
            window_local_x: 106.0,
            window_local_y: 86.0,
            window_frame: [0.0, 50.0, 400.0, 250.0],
            state: CheckboxState::Off,
        };
        let near = PixelCheckbox {
            window_local_x: 108.0,
            window_local_y: 84.0,
            ..original
        };
        let far = PixelCheckbox {
            window_local_x: 130.0,
            ..original
        };
        let resized = PixelCheckbox {
            window_frame: [0.0, 50.0, 430.0, 250.0],
            ..original
        };
        assert!(original.same_control_as(near, 3.0));
        assert!(!original.same_control_as(far, 3.0));
        assert!(!original.same_control_as(resized, 3.0));
        assert!(frames_agree(
            [0.0, 50.0, 400.0, 250.0],
            [0.5, 49.5, 400.5, 250.5],
            1.0
        ));
        assert!(!frames_agree(
            [0.0, 50.0, 400.0, 250.0],
            [0.0, 50.0, 405.0, 250.0],
            1.0
        ));
        assert!(remote_debugging_cleanup_required(false, true));
        assert!(!remote_debugging_cleanup_required(false, false));
    }

    #[test]
    fn pixel_checkbox_click_retries_only_the_same_control_after_it_settles() {
        let original = PixelCheckbox {
            screen_x: 106.0,
            screen_y: 136.0,
            window_local_x: 106.0,
            window_local_y: 86.0,
            window_frame: [0.0, 50.0, 400.0, 250.0],
            state: CheckboxState::Off,
        };
        let moved = PixelCheckbox {
            window_local_x: 130.0,
            ..original
        };
        let start = Instant::now();
        let settled = start + PIXEL_CHECKBOX_RETRY_SETTLE;

        // The first click needs no prior identity or settle interval.
        assert!(pixel_checkbox_click_allowed(0, None, start, None, original));
        // A swallowed click is retried once the previous click had time to land.
        assert!(!pixel_checkbox_click_allowed(
            1,
            Some(start),
            start + Duration::from_millis(200),
            Some(original),
            original
        ));
        assert!(pixel_checkbox_click_allowed(
            1,
            Some(start),
            settled,
            Some(original),
            original
        ));
        // A different control is never clicked as a retry.
        assert!(!pixel_checkbox_click_allowed(
            1,
            Some(start),
            settled,
            Some(original),
            moved
        ));
        // Retries stay bounded.
        assert!(!pixel_checkbox_click_allowed(
            PIXEL_CHECKBOX_MAX_ATTEMPTS,
            Some(start),
            settled,
            Some(original),
            original
        ));
        // Every allowed click, including the settle waits, fits the setup deadline.
        assert!(
            PIXEL_CHECKBOX_RETRY_SETTLE * u32::from(PIXEL_CHECKBOX_MAX_ATTEMPTS - 1)
                < EXISTING_PROFILE_SETUP_READY_TIMEOUT
        );
    }

    fn new_tab(before: &[AXNode], after: Vec<AXNode>) -> NewTab {
        find_new_tab(before, &tree(after), |l, r| l == r, chrome())
    }

    #[test]
    fn new_tab_cleanup_selects_only_the_new_tabs_close_control() {
        let before = vec![
            tree_node("AXRadioButton", Some("Original"), 10, 1),
            tree_node("AXButton", Some("Close"), 11, 2),
        ];
        let mut after = before.clone();
        after.push(tree_node("AXRadioButton", Some("New Tab"), 20, 1));
        after.push(tree_node("AXButton", Some("Close"), 21, 2));
        assert_eq!(
            new_tab(&before, after),
            NewTab::One {
                tab: 20,
                close_buttons: vec![21]
            }
        );
    }

    #[test]
    fn new_tab_cleanup_keeps_a_tab_whose_close_control_is_missing() {
        // The other tab's Close button must not stand in for the missing one.
        let before = vec![
            tree_node("AXRadioButton", Some("Original"), 10, 1),
            tree_node("AXButton", Some("Close"), 11, 2),
        ];
        assert_eq!(new_tab(&before, before.clone()), NewTab::Missing);
        let mut after = before.clone();
        after.insert(0, tree_node("AXRadioButton", Some("New Tab"), 20, 1));
        assert_eq!(
            new_tab(&before, after),
            NewTab::One {
                tab: 20,
                close_buttons: vec![]
            }
        );
    }

    #[test]
    fn new_tab_cleanup_proves_nothing_from_a_cut_off_walk() {
        let cut_offs: [fn(&mut TreeWalkResult); 3] = [
            |tree| tree.truncated = true,
            |tree| tree.depth_truncated = true,
            |tree| tree.window_scope = None,
        ];
        for cut_off in cut_offs {
            let mut after = tree(vec![
                tree_node("AXRadioButton", Some("New Tab"), 20, 1),
                tree_node("AXButton", Some("Close"), 21, 2),
            ]);
            cut_off(&mut after);
            assert_eq!(
                find_new_tab(&[], &after, |l, r| l == r, chrome()),
                NewTab::CutOff
            );
            for close_sent in [false, true] {
                assert_eq!(
                    next_close_step(&after, 20, close_sent, |l, r| l == r, chrome()),
                    CloseStep::Wait
                );
                assert_eq!(
                    next_close_step(&after, 99, close_sent, |l, r| l == r, chrome()),
                    CloseStep::Wait
                );
            }
        }
    }

    #[test]
    fn new_tab_cleanup_refuses_multiple_new_tabs() {
        let before = vec![tree_node("AXRadioButton", Some("Original"), 10, 1)];
        let mut after = tree(vec![
            tree_node("AXRadioButton", Some("Original"), 10, 1),
            tree_node("AXRadioButton", Some("New Tab"), 20, 1),
            tree_node("AXButton", Some("Close"), 21, 2),
            tree_node("AXRadioButton", Some("New Tab"), 30, 1),
            tree_node("AXButton", Some("Close"), 31, 2),
        ]);
        for truncated in [false, true] {
            after.truncated = truncated;
            assert_eq!(
                find_new_tab(&before, &after, |l, r| l == r, chrome()),
                NewTab::Several
            );
        }
    }

    #[test]
    fn new_tab_cleanup_collapses_repeated_tab_and_close_identities() {
        let before = vec![tree_node("AXRadioButton", Some("Original"), 10, 1)];
        let after = tree(vec![
            tree_node("AXRadioButton", Some("Original"), 110, 1),
            tree_node("AXRadioButton", Some("New Tab"), 20, 1),
            tree_node("AXButton", Some("Close"), 21, 2),
            tree_node("AXButton", Some("Close"), 121, 2),
            tree_node("AXRadioButton", Some("New Tab"), 120, 1),
            tree_node("AXButton", Some("Close"), 221, 2),
            tree_node("AXRadioButton", Some("New Tab"), 220, 1),
            tree_node("AXButton", Some("Close"), 321, 2),
            tree_node("AXRadioButton", Some("New Tab"), 320, 1),
            tree_node("AXButton", Some("Close"), 421, 2),
        ]);
        assert_eq!(
            find_new_tab(
                &before,
                &after,
                |left, right| left % 100 == right % 100,
                chrome(),
            ),
            NewTab::One {
                tab: 20,
                close_buttons: vec![21]
            }
        );
    }

    #[test]
    fn new_tab_cleanup_reports_distinct_close_identities() {
        let after = vec![
            tree_node("AXRadioButton", Some("New Tab"), 20, 1),
            tree_node("AXButton", Some("Close"), 21, 2),
            tree_node("AXButton", Some("Close"), 22, 2),
        ];
        assert_eq!(
            new_tab(&[], after),
            NewTab::One {
                tab: 20,
                close_buttons: vec![21, 22]
            }
        );
    }

    /// A user tab (10) and setup's tab (20) with no Close button, plus the
    /// address field.
    fn setup_window(setup_tab: &str, address: Option<&str>) -> TreeWalkResult {
        let mut user = tree_node("AXRadioButton", Some("Original"), 10, 1);
        user.selected = Some(false);
        let mut setup = tree_node("AXRadioButton", Some(setup_tab), 20, 1);
        setup.selected = Some(true);
        let mut omnibox = tree_node("AXTextField", Some("Address and search bar"), 30, 1);
        omnibox.value = address.map(str::to_owned);
        tree(vec![user, setup, omnibox])
    }

    fn close_step(tree: &TreeWalkResult, close_sent: bool) -> CloseStep {
        next_close_step(tree, 20, close_sent, |l, r| l == r, chrome())
    }

    #[test]
    fn setup_tab_close_prefers_its_own_close_button() {
        let mut window = setup_window(chrome().page_titles[0], Some(chrome().setup_url));
        window
            .nodes
            .insert(1, tree_node("AXButton", Some("Close"), 11, 2));
        assert_eq!(close_step(&window, false), CloseStep::SendShortcut);
        window
            .nodes
            .insert(3, tree_node("AXButton", Some("Close"), 21, 2));
        assert_eq!(close_step(&window, false), CloseStep::PressButton(21));
        // The button is exact whichever tab is selected.
        window.nodes[0].selected = Some(true);
        window.nodes[2].selected = Some(false);
        assert_eq!(close_step(&window, false), CloseStep::PressButton(21));
    }

    #[test]
    fn setup_tab_shortcut_requires_the_setup_page_or_a_blank_tab() {
        let url = chrome().setup_url;
        let title = chrome().page_titles[0];
        for (tab, address) in [
            (title, Some(url)),
            ("New Tab", None),
            ("New Tab", Some(url)),
            ("New Tab", Some("chrome://insp")),
        ] {
            assert_eq!(
                close_step(&setup_window(tab, address), false),
                CloseStep::SendShortcut,
                "{tab:?} at {address:?}"
            );
        }
        let hint = "Search or type a URL";
        let mut hinted = setup_window("New Tab", Some(hint));
        assert_eq!(close_step(&hinted, false), CloseStep::Wait);
        hinted.nodes[2].placeholder = Some(hint.to_owned());
        assert_eq!(close_step(&hinted, false), CloseStep::SendShortcut);
        for (tab, address) in [
            (title, None),
            (title, Some("https://example.test/")),
            ("New Tab", Some("https://example.test/")),
            ("Example", Some(url)),
            ("Example", None),
        ] {
            assert_eq!(
                close_step(&setup_window(tab, address), false),
                CloseStep::Wait,
                "{tab:?} at {address:?}"
            );
        }
    }

    #[test]
    fn setup_tab_shortcut_requires_the_only_selected_tab() {
        for (user, setup) in [
            (Some(true), Some(false)),
            (Some(true), Some(true)),
            (Some(false), None),
        ] {
            let mut window = setup_window("New Tab", None);
            window.nodes[0].selected = user;
            window.nodes[1].selected = setup;
            assert_eq!(close_step(&window, false), CloseStep::Wait);
        }
        // A tab without AXSelected reports its selection as its value.
        for (value, step) in [("1", CloseStep::SendShortcut), ("0", CloseStep::Wait)] {
            let mut window = setup_window("New Tab", None);
            window.nodes[1].selected = None;
            window.nodes[1].value_state = Some(value.to_owned());
            assert_eq!(close_step(&window, false), step);
        }
    }

    #[test]
    fn setup_tab_close_is_sent_once_and_proven_by_the_tabs_absence() {
        let mut window = setup_window("New Tab", None);
        assert_eq!(close_step(&window, true), CloseStep::Wait);
        window.nodes.remove(1);
        assert_eq!(close_step(&window, true), CloseStep::Closed);
        // Gone without a close of ours: moved to another window, for one.
        assert_eq!(close_step(&window, false), CloseStep::Wait);

        // The window's last tab takes the window along. Only a list that was
        // read and lacks the window proves that.
        window.window_scope = Some(WindowScope::NotFound);
        assert_eq!(close_step(&window, true), CloseStep::Wait);
        let listed = WindowInfo {
            window_id: 42,
            pid: 7,
            app_name: String::new(),
            title: String::new(),
            bounds: crate::windows::WindowBounds {
                x: 0.0,
                y: 0.0,
                width: 0.0,
                height: 0.0,
            },
            layer: 0,
            z_index: 0,
            is_on_screen: false,
            current_space_id: None,
            on_current_space: None,
            space_ids: None,
        };
        assert!(!window_is_gone(&[], 42));
        assert!(!window_is_gone(std::slice::from_ref(&listed), 42));
        assert!(window_is_gone(&[listed], 43));

        assert!(press_may_have_landed(kAXErrorSuccess));
        assert!(press_may_have_landed(
            crate::ax::bindings::kAXErrorCannotComplete
        ));
        assert!(!press_may_have_landed(kAXErrorInvalidUIElement));
        assert!(!press_may_have_landed(kAXErrorActionUnsupported));
    }

    #[test]
    fn a_browser_is_claimed_once_until_the_claim_is_dropped() {
        // No real process has a negative pid.
        let pid = -4242;
        let claim = BrowserClaim::take(pid).unwrap();
        assert!(BrowserClaim::take(pid).is_err());
        assert!(refuse_claimed_browser(i64::from(pid)).is_err());
        assert!(refuse_claimed_browser(i64::from(pid - 1)).is_ok());
        drop(claim);
        assert!(refuse_claimed_browser(i64::from(pid)).is_ok());
        assert!(BrowserClaim::take(pid).is_ok());
    }

    #[test]
    fn setup_navigation_selects_only_the_exact_omnibox_suggestion() {
        let omnibox = node(
            "AXTextField",
            Some("Address and search bar"),
            Some(chrome().setup_url),
            &["AXPress"],
        );
        let mut popup = node("AXWebArea", Some("Omnibox Popup"), None, &[]);
        popup.depth = 1;
        let mut menu = node("AXMenu", None, None, &[]);
        menu.depth = 2;
        let mut exact = node(
            "AXMenuItem",
            Some(&format!(
                "{}, press Tab then Enter to Remove Suggestion.",
                chrome().setup_url
            )),
            None,
            &["AXPress"],
        );
        exact.element_ptr = 42;
        exact.depth = 3;
        let mut search = node(
            "AXMenuItem",
            Some("chrome://inspect/#remote-debugging search, Google Search"),
            None,
            &["AXPress"],
        );
        search.depth = 3;
        let mut outside = node(
            "AXMenuItem",
            Some(chrome().setup_url),
            Some(chrome().setup_url),
            &["AXPress"],
        );
        outside.element_ptr = 99;
        outside.depth = 1;

        assert_eq!(
            exact_omnibox_suggestion(&[omnibox, popup, menu, exact, search, outside], chrome())
                .unwrap(),
            Some(42)
        );
    }

    #[test]
    fn setup_navigation_rejects_search_suggestion() {
        assert!(!is_exact_setup_suggestion(
            "chrome://inspect/#remote-debugging search, Google Search",
            chrome().setup_url
        ));
    }

    #[test]
    fn setup_navigation_refuses_multiple_exact_suggestions() {
        let first_element = ApplicationElement::new(std::process::id() as i32);
        let second_element = ApplicationElement::new(std::process::id() as i32 + 1);
        let omnibox = node(
            "AXTextField",
            Some("Address and search bar"),
            Some(chrome().setup_url),
            &["AXPress"],
        );
        let mut popup = node("AXWebArea", Some("Omnibox Popup"), None, &[]);
        popup.depth = 1;
        let mut first = node("AXMenuItem", Some(chrome().setup_url), None, &["AXPress"]);
        first.element_ptr = first_element.0 as usize;
        first.depth = 2;
        let mut second = first.clone();
        second.element_ptr = second_element.0 as usize;

        assert_eq!(
            exact_omnibox_suggestion(&[omnibox, popup, first, second], chrome())
                .unwrap_err()
                .code,
            BrowserRefusalCode::BrowserWrongTargetRefused
        );
    }

    #[test]
    fn setup_navigation_collapses_only_repeated_accessibility_identities() {
        let first = ApplicationElement::new(std::process::id() as i32);
        let repeated = ApplicationElement::new(std::process::id() as i32);
        let distinct = ApplicationElement::new(std::process::id() as i32 + 1);
        let mut omnibox = tree_node(
            "AXTextField",
            Some("Address and search bar"),
            first.0 as usize,
            0,
        );
        omnibox.value = Some(chrome().setup_url.into());
        let mut repeated_omnibox = omnibox.clone();
        repeated_omnibox.element_ptr = repeated.0 as usize;
        let mut nodes = vec![
            omnibox,
            repeated_omnibox,
            tree_node("AXWebArea", Some("Omnibox Popup"), first.0 as usize, 1),
            tree_node("AXMenuItem", Some(chrome().setup_url), first.0 as usize, 2),
            tree_node(
                "AXMenuItem",
                Some(chrome().setup_url),
                repeated.0 as usize,
                2,
            ),
            tree_node("AXWebArea", Some("Omnibox Popup"), repeated.0 as usize, 1),
            tree_node(
                "AXMenuItem",
                Some(chrome().setup_url),
                repeated.0 as usize,
                2,
            ),
        ];
        assert_eq!(
            exact_omnibox_suggestion(&nodes, chrome()).unwrap(),
            Some(first.0 as usize)
        );
        nodes.insert(
            5,
            tree_node(
                "AXMenuItem",
                Some(chrome().setup_url),
                distinct.0 as usize,
                2,
            ),
        );
        assert_eq!(
            exact_omnibox_suggestion(&nodes, chrome()).unwrap_err().code,
            BrowserRefusalCode::BrowserWrongTargetRefused
        );
    }

    #[test]
    fn unknown_checkbox_values_refuse() {
        assert_eq!(checkbox_state(Some(false)).unwrap(), CheckboxState::Off);
        assert_eq!(checkbox_state(Some(true)).unwrap(), CheckboxState::On);
        assert_eq!(
            checkbox_state(None).unwrap_err().code,
            BrowserRefusalCode::BrowserWrongTargetRefused
        );
    }
}
