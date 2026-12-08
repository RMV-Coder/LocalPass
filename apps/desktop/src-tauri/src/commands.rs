// SPDX-License-Identifier: MPL-2.0
// This file is part of the LocalPass desktop GUI. See apps/desktop/LICENSE.

//! The Tauri command surface — **the only bridge** between the webview and any
//! secret handling.
//!
//! # The security boundary (PRD §6.5 — the hard rule)
//!
//! The webview *renders and requests*; every secret stays in Rust. These
//! `#[tauri::command]` functions are the complete set of operations JS can
//! invoke. Their return types are the masked view models in [`crate::model`],
//! and the split is deliberate:
//!
//! - [`status`], [`list_vaults`], [`list_items`], [`get_item`], [`search`] never
//!   return a secret value. `get_item` calls the daemon with `reveal = false`
//!   **and** re-masks through [`crate::model::item_view_masked`], which drops any
//!   secret field's value entirely — double-locked.
//! - [`reveal_field`] and [`totp`] are the **only** commands that return a secret
//!   value, and only for a single field/item, on an explicit user gesture (a
//!   Reveal/Copy click or opening a TOTP item). They return the value straight
//!   to the caller; the webview holds it in component-local state, never a store,
//!   and clears it on navigation (enforced on the Svelte side).
//! - [`generate_password`] / [`generate_passphrase`] compute locally (no daemon;
//!   see [`crate::generate`]); the generated secret is likewise transient.
//!
//! The master password crosses exactly once, in [`unlock`], straight into the
//! daemon `Unlock` request, and is zeroized immediately after. No key material
//! or password is ever stored in the backend beyond that call.

use lp_daemon::protocol::{Request, Response};
use zeroize::Zeroize;

use crate::daemon::{self, DaemonError};
use crate::item_input::{self, NewItemInput};
use crate::model::{
    self, AdoptedVaultView, CreatedAccount, DeviceIdentityView, GeneratedView, ItemSummaryView,
    ItemView, PeerView, PendingDeviceView, SessionState, SyncAdoptView, SyncDeviceView,
    SyncPullView, SyncPushView, SyncStatusView, TotpView, TrashEntryView, VaultView,
};

/// Map a [`DaemonError`] into the `SessionState`-flavoured error the UI shows.
/// `NotRunning` becomes [`SessionState::NoDaemon`]; a transport error becomes a
/// secret-free [`SessionState::Error`]. Both are serialized as the command's
/// `Err` payload so the frontend can render the right screen.
fn daemon_err_state(e: &DaemonError) -> SessionState {
    match e {
        DaemonError::NotRunning => SessionState::NoDaemon,
        DaemonError::Transport(m) => SessionState::Error { message: m.clone() },
    }
}

/// Turn a daemon [`Response::Error`] / `Locked` / `WrongProfile` into a
/// human-readable, secret-free command error string. Returns `Ok(())` for any
/// non-error response.
fn check_response_error(resp: &Response) -> Result<(), String> {
    match resp {
        Response::Error { message, .. } => Err(message.clone()),
        Response::Locked => Err("the vault is locked".into()),
        Response::WrongProfile { expected } => Err(format!(
            "the running daemon serves a different profile ({expected})"
        )),
        _ => Ok(()),
    }
}

/// Start the LocalPass background service if it isn't running, then report the
/// session state. This is the command the UI calls **on launch** so a first-run
/// user never has to start a daemon by hand.
///
/// Returns `Ok(status)` once a daemon is up (freshly started or already
/// running); returns [`SessionState::Error`] with secret-free guidance if the
/// service binary cannot be found or fails to become ready. Never returns a
/// secret; never blocks the UI beyond the short readiness wait.
#[tauri::command]
pub fn ensure_service() -> SessionState {
    match daemon::ensure_running() {
        Ok(()) => status(),
        Err(message) => SessionState::Error { message },
    }
}

/// Report the current session state (locked / unlocked / no-daemon / …).
///
/// This is the command the UI polls to decide which screen to show. It never
/// returns a secret. A `NoDaemon` / transport problem is surfaced as an `Ok`
/// [`SessionState`] (not an `Err`), because "no daemon" is a normal UI state,
/// not a failure — the unlock screen shows guidance.
#[tauri::command]
pub fn status() -> SessionState {
    let profile = match daemon::profile_string() {
        Ok(p) => p,
        Err(m) => return SessionState::Error { message: m },
    };
    // `keepalive: false` is load-bearing: this is a *poll*, and an observer must
    // not postpone the auto-lock it is observing (PR #28). A keep-alive Status
    // here would reset the daemon's idle timer on every tick and the vault would
    // never auto-lock while the window is open.
    match daemon::call(&Request::Status {
        profile,
        keepalive: false,
    }) {
        Ok(resp) => {
            let state = model::session_state_from_status(&resp);
            // A daemon that is up but Locked may simply have no account yet (a
            // first-run user). Distinguish that so the UI shows onboarding, not
            // the unlock screen. Only downgrade Locked → NoAccount; an Unlocked
            // session by definition has an account.
            promote_locked_to_no_account(state)
        }
        Err(DaemonError::NotRunning) => SessionState::NoDaemon,
        Err(DaemonError::Transport(m)) => SessionState::Error { message: m },
    }
}

/// If `state` is `Locked` **and** no account file exists on disk, replace it
/// with [`SessionState::NoAccount`] so the UI routes to onboarding. Any other
/// state (including a Locked state where an account *does* exist) is unchanged.
///
/// A failure to resolve the profile leaves the state as-is (the unlock screen is
/// the safe default; onboarding is only offered when we are sure no account
/// exists).
fn promote_locked_to_no_account(state: SessionState) -> SessionState {
    if let SessionState::Locked { profile } = &state {
        match daemon::account_exists() {
            Ok(false) => {
                return SessionState::NoAccount {
                    profile: profile.clone(),
                };
            }
            _ => return state,
        }
    }
    state
}

/// Unlock the vault with the master password.
///
/// The password is forwarded straight into the daemon `Unlock` request and
/// **zeroized here immediately after** — the backend keeps no copy. The daemon
/// reads the on-device Secret Key from `<profile>/secret-key` itself (we pass
/// `secret_key: None`). On success returns the fresh [`SessionState`]; on a
/// wrong password returns an `Err` with a secret-free message the UI shows in
/// the error region (aria-live).
#[tauri::command]
pub fn unlock(password: String) -> Result<SessionState, String> {
    unlock_inner(password).map_err(|f| f.message)
}

/// Why an unlock failed. `auth` is the daemon's own flag: the password (or
/// Secret Key) was wrong, as opposed to a transport or state problem.
struct UnlockFailure {
    auth: bool,
    message: String,
}

impl From<String> for UnlockFailure {
    fn from(message: String) -> Self {
        Self {
            auth: false,
            message,
        }
    }
}

/// [`unlock`]'s body, shared with [`hello_unlock`] (which must tell a wrong
/// password — a stale Hello enrolment — from any other failure). Takes the
/// password by value and zeroizes every copy, success or not.
fn unlock_inner(mut password: String) -> Result<SessionState, UnlockFailure> {
    // Make unlock self-sufficient: if the service isn't up (or died), start it
    // first, so the user never sees a "no daemon" failure on the unlock path.
    // On failure the password is still zeroized below (we return before use).
    if let Err(message) = daemon::ensure_running() {
        password.zeroize();
        return Err(message.into());
    }
    let profile = match daemon::profile_string() {
        Ok(p) => p,
        Err(m) => {
            password.zeroize();
            return Err(m.into());
        }
    };
    let req = Request::Unlock {
        profile,
        password: password.clone(),
        secret_key: None,
        autolock_secs: None,
    };
    // Zeroize our local copies of the password as soon as the request owns it.
    password.zeroize();

    let result = daemon::call(&req);
    // The request struct still holds a password copy; drop it zeroized.
    let mut req = req;
    req.zeroize_secrets();

    match result {
        Ok(Response::Ok { .. }) => Ok(status()),
        Ok(Response::Error { message, auth }) => Err(UnlockFailure { auth, message }),
        Ok(Response::Locked) => Err("unlock failed: the vault is still locked"
            .to_string()
            .into()),
        Ok(Response::WrongProfile { expected }) => {
            Err(format!("the running daemon serves a different profile ({expected})").into())
        }
        Ok(other) => Err(format!("unexpected daemon response: {}", other.kind()).into()),
        Err(e) => Err(daemon_err_state(&e).error_message().into()),
    }
}

// --- App info + Windows Hello unlock ---------------------------------------

/// The running app's version, platform and profile (Settings → About).
#[tauri::command]
pub fn app_info(app: tauri::AppHandle) -> model::AppInfoView {
    model::AppInfoView {
        version: app.package_info().version.to_string(),
        platform: std::env::consts::OS.to_string(),
        profile: daemon::profile_string().unwrap_or_default(),
    }
}

/// Where Hello enrolments live: the app's LOCAL (non-roaming) data dir, so a
/// roaming Windows profile never carries one to another machine.
fn hello_dir(app: &tauri::AppHandle) -> Result<std::path::PathBuf, String> {
    use tauri::Manager;
    app.path()
        .app_local_data_dir()
        .map_err(|e| format!("could not find the app data folder: {e}"))
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| format!("background task failed: {e}"))
}

/// Whether Windows Hello can unlock here, and whether it is on for this profile.
/// Async (off the main thread): the WinRT availability check blocks briefly.
#[tauri::command]
pub async fn hello_status(app: tauri::AppHandle) -> Result<model::HelloStatusView, String> {
    let dir = hello_dir(&app)?;
    let profile = daemon::profile_string()?;
    let (supported, enrolled) = blocking(move || crate::hello::status(&dir, &profile)).await?;
    Ok(model::HelloStatusView {
        supported,
        enrolled,
    })
}

/// Turn on Windows Hello unlock. The service checks the master password first
/// (the same check as a presence confirmation, so wrong guesses count toward
/// its lock-out); only then is it sealed under a Hello key (one or two Hello
/// prompts). The password is zeroized on every path and never returned.
#[tauri::command]
pub async fn hello_enable(app: tauri::AppHandle, password: String) -> Result<(), String> {
    let password = zeroize::Zeroizing::new(password);
    let dir = hello_dir(&app)?;
    let profile = daemon::profile_string()?;
    let mut check = Request::ConfirmPresence {
        profile: profile.clone(),
        password: password.to_string(),
    };
    let result = daemon::call(&check);
    check.zeroize_secrets();
    match result.map_err(|e| e.to_string())? {
        Response::PresenceGrant {
            token,
            expires_in_secs,
        } => {
            lp_daemon::presence::set_grant(token, std::time::Duration::from_secs(expires_in_secs));
        }
        other => {
            check_response_error(&other)?;
            return Err(format!("unexpected daemon response: {}", other.kind()));
        }
    }
    blocking(move || crate::hello::enroll(&dir, &profile, password.as_bytes()))
        .await?
        .map_err(|e| e.message())
}

/// Turn off Windows Hello unlock (deletes the sealed password and the key).
#[tauri::command]
pub async fn hello_disable(app: tauri::AppHandle) -> Result<(), String> {
    let dir = hello_dir(&app)?;
    let profile = daemon::profile_string()?;
    blocking(move || crate::hello::disable(&dir, &profile))
        .await?
        .map_err(|e| e.message())
}

/// Unlock with Windows Hello: one Hello prompt unseals the master password
/// here in Rust, and it goes straight into the ordinary unlock. If the service
/// says the password is wrong, the master password has changed since
/// enrolment: the stale enrolment is deleted and the user is told why.
#[tauri::command]
pub async fn hello_unlock(app: tauri::AppHandle) -> Result<SessionState, String> {
    use crate::hello::{self, HelloError};
    let dir = hello_dir(&app)?;
    let profile = daemon::profile_string()?;
    let (d, p) = (dir.clone(), profile.clone());
    let sealed = blocking(move || hello::unseal(&d, &p)).await?;
    let secret = match sealed {
        Ok(s) => s,
        Err(HelloError::Stale) => {
            let _ = hello::disable(&dir, &profile);
            return Err(HelloError::Stale.message());
        }
        Err(e) => return Err(e.message()),
    };
    let password = match String::from_utf8(secret.to_vec()) {
        Ok(p) => p,
        Err(e) => {
            let mut bytes = e.into_bytes();
            bytes.zeroize();
            let _ = hello::disable(&dir, &profile);
            return Err(HelloError::Stale.message());
        }
    };
    drop(secret);
    match blocking(move || unlock_inner(password)).await? {
        Ok(state) => Ok(state),
        Err(UnlockFailure { auth: true, .. }) => {
            let _ = hello::disable(&dir, &profile);
            Err(HelloError::Stale.message())
        }
        Err(f) => Err(f.message),
    }
}

/// Minimum master-password length for account creation. Mirrors the CLI's
/// `init::MIN_PASSWORD_LEN` — a clear length floor is the honest interim guard
/// (the Secret Key is what makes even a weak password non-offline-crackable).
const MIN_PASSWORD_LEN: usize = 10;

/// Create a brand-new account (zero-terminal onboarding — PRD §4.11).
///
/// Validates that `password == confirm` and is at least [`MIN_PASSWORD_LEN`]
/// characters, then forwards the password straight into the daemon's
/// `CreateAccount` request and **zeroizes every local copy immediately after**
/// (exactly as [`unlock`] does). On success the daemon has written the Secret
/// Key file, created the default `personal` vault, and is holding the unlocked
/// session; we return a [`CreatedAccount`] whose `secret_key` the UI shows once
/// for the Emergency Kit (component-local, cleared on navigation — never a
/// store, never persisted here).
///
/// If the daemon reports an account already exists, that surfaces as an `Err`.
#[tauri::command]
pub fn create_account(mut password: String, mut confirm: String) -> Result<CreatedAccount, String> {
    // Validate before touching the daemon. Zeroize both copies on every early
    // return so a rejected attempt leaves no plaintext behind.
    if password != confirm {
        password.zeroize();
        confirm.zeroize();
        return Err("the passwords do not match".into());
    }
    if password.chars().count() < MIN_PASSWORD_LEN {
        password.zeroize();
        confirm.zeroize();
        return Err(format!(
            "master password must be at least {MIN_PASSWORD_LEN} characters"
        ));
    }
    // The confirm copy is no longer needed; drop it zeroized now.
    confirm.zeroize();

    // Ensure the service is up first (the GUI is a client and cannot create the
    // account itself), mirroring the unlock path.
    if let Err(message) = daemon::ensure_running() {
        password.zeroize();
        return Err(message);
    }
    let profile = daemon::profile_string()?;
    let req = Request::CreateAccount {
        profile,
        password: password.clone(),
    };
    // Zeroize our local copy as soon as the request owns it.
    password.zeroize();

    let result = daemon::call(&req);
    // The request struct still holds a password copy; drop it zeroized.
    let mut req = req;
    req.zeroize_secrets();

    match result {
        Ok(Response::AccountCreated {
            secret_key,
            profile,
            vault_count,
        }) => Ok(CreatedAccount {
            secret_key,
            profile,
            vault_count,
        }),
        Ok(Response::Error { message, .. }) => Err(message),
        Ok(Response::WrongProfile { expected }) => Err(format!(
            "the running daemon serves a different profile ({expected})"
        )),
        Ok(other) => Err(format!("unexpected daemon response: {}", other.kind())),
        Err(e) => Err(daemon_err_state(&e).error_message()),
    }
}

/// Lock the vault now (zeroizing key material in the daemon). Idempotent.
/// Also clears the clipboard if it still holds a secret this app copied.
#[tauri::command]
pub fn lock() -> Result<SessionState, String> {
    crate::clipboard::clear_on_lock();
    // A presence grant vouches for a person at this unlock only.
    lp_daemon::presence::clear_grant();
    match daemon::call(&Request::Lock) {
        Ok(_) => Ok(status()),
        Err(DaemonError::NotRunning) => Ok(SessionState::NoDaemon),
        Err(e) => Err(e.to_string()),
    }
}

/// Lock the vault because the app is closing. Closing the window is how a person
/// says they are done, whichever window control or shortcut they used, and the
/// background service stays running for the next launch. A service that is
/// already gone (an update stops it first) has nothing to lock.
pub fn lock_on_exit() {
    crate::clipboard::clear_on_lock();
    lp_daemon::presence::clear_grant();
    let _ = daemon::call(&Request::Lock);
}

/// Confirm a person is present by re-entering the master password, while an AI
/// agent is connected (`mcp-server.md` §7). On success the daemon's short-lived
/// grant is kept in this process's memory and rides on every later request, so
/// the change the user was making can be retried. The password is dropped
/// (zeroized) here and the grant never reaches the webview.
///
/// # Errors
///
/// `"wrong master password"` (and, after too many, the vault locks), or any
/// other secret-free daemon or transport error.
#[tauri::command]
pub fn confirm_presence(password: String) -> Result<(), String> {
    let profile = daemon::profile_string()?;
    let mut request = Request::ConfirmPresence { profile, password };
    let result = daemon::call(&request);
    request.zeroize_secrets();
    match result.map_err(|e| e.to_string())? {
        Response::PresenceGrant {
            token,
            expires_in_secs,
        } => {
            lp_daemon::presence::set_grant(token, std::time::Duration::from_secs(expires_in_secs));
            Ok(())
        }
        other => {
            check_response_error(&other)?;
            Err(format!("unexpected daemon response: {}", other.kind()))
        }
    }
}

/// Copy a SECRET the webview already holds (a revealed field, a TOTP code, a
/// generated password, the Emergency Kit key) to the system clipboard,
/// excluded from clipboard history and cloud sync, and cleared again after
/// [`crate::clipboard::CLEAR_AFTER`] or on lock. See [`crate::clipboard`].
/// Returns nothing: no value crosses back to the webview.
#[tauri::command]
pub fn copy_secret(text: String) -> Result<(), String> {
    let text = zeroize::Zeroizing::new(text);
    crate::clipboard::copy_secret(&text)
}

/// List the vaults for the sidebar. Requires an unlocked session.
#[tauri::command]
pub fn list_vaults() -> Result<Vec<VaultView>, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::ListVaults { profile }).map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::Vaults { vaults } => Ok(vaults
            .into_iter()
            .map(|(id, name)| VaultView { id, name })
            .collect()),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Create a new vault by name (requires an unlocked session). Returns the new
/// vault id. Carries no secret.
#[tauri::command]
pub fn create_vault(name: String) -> Result<String, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::CreateVault { profile, name }).map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::Ok { message } => Ok(message.unwrap_or_default()),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Soft-delete a vault by name or id. The vault becomes unlisted and unopenable
/// (the file is left in place); the webview confirms intent with a typed prompt
/// before calling this.
#[tauri::command]
pub fn delete_vault(vault: String) -> Result<(), String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::DeleteVault { profile, vault }).map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::Ok { .. } => Ok(()),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// List the items in `vault` (metadata + non-secret fields only).
#[tauri::command]
pub fn list_items(vault: String) -> Result<Vec<ItemSummaryView>, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::ListItems { profile, vault }).map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::Items { items } => Ok(items.iter().map(model::summary_view).collect()),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Offline password-health audit for a vault (the "Security"/Watchtower view).
/// The daemon computes it and returns **metadata only** — no secret value ever
/// reaches this backend or the webview.
#[tauri::command]
pub fn password_health(vault: String) -> Result<Vec<model::PasswordHealthView>, String> {
    let profile = daemon::profile_string()?;
    let resp =
        daemon::call(&Request::PasswordHealth { profile, vault }).map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::PasswordHealth { entries } => {
            Ok(entries.iter().map(model::health_view).collect())
        }
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Get one item as a **masked** detail view — secret field values are NOT
/// included. The daemon is asked with `reveal = false`, and the result is
/// re-masked through [`model::item_view_masked`] for defense in depth.
#[tauri::command]
pub fn get_item(vault: String, id: String) -> Result<ItemView, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::GetItem {
        profile,
        vault,
        target: id,
        version: None,
        reveal: false,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::Item { item } => Ok(model::item_view_masked(&item)),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Reveal exactly ONE secret field's value, on an explicit user gesture.
///
/// This is one of only two commands that return a secret. It fetches the item
/// with `reveal = true` and extracts the single named field, so the response
/// carries just that one value to the webview — which holds it transiently and
/// clears it on navigation.
#[tauri::command]
pub fn reveal_field(vault: String, id: String, field: String) -> Result<String, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::GetItem {
        profile,
        vault,
        target: id,
        version: None,
        reveal: true,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::Item { item } => model::find_field_value(&item, &field)
            .map(std::string::ToString::to_string)
            .ok_or_else(|| format!("no field named {field:?} on this item")),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Full-text search within `vault`. Never returns secret values.
#[tauri::command]
pub fn search(vault: String, query: String) -> Result<Vec<ItemSummaryView>, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::Search {
        profile,
        vault,
        query,
        type_filter: None,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::Items { items } => Ok(items.iter().map(model::summary_view).collect()),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Compute the live TOTP code for a `totp` item. The TOTP *secret* stays inside
/// the daemon — only the finished code and countdown metadata cross the wire.
#[tauri::command]
pub fn totp(vault: String, id: String) -> Result<TotpView, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::Totp {
        profile,
        vault,
        target: id,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::Totp {
            code,
            seconds_remaining,
            period,
            digits,
            algo,
        } => Ok(TotpView {
            code,
            seconds_remaining,
            period,
            digits,
            algo,
        }),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Generate a random-character password locally (no daemon).
#[tauri::command]
pub fn generate_password(length: usize, symbols: bool) -> Result<GeneratedView, String> {
    crate::generate::password(length, symbols)
}

/// Generate an EFF-wordlist passphrase locally (no daemon).
#[tauri::command]
pub fn generate_passphrase(words: usize, separator: String) -> Result<GeneratedView, String> {
    crate::generate::passphrase(words, &separator)
}

/// Parse pasted raw `.env` text into ordered `KEY=value` entries (no daemon).
///
/// Pure and secret-free with respect to the daemon: the pasted text is no more
/// sensitive than the entries it becomes, and both stay inside the app (this is
/// the "Paste .env" import in the item form). Parsing lives in Rust so the GUI
/// shares one tested implementation of the canonical dotenv rules (see
/// [`crate::dotenv`]): blank/`#` lines skipped, a leading `export ` tolerated,
/// split on the first `=`, a single matching quote-pair stripped, no
/// interpolation, non-empty keys; malformed lines are skipped.
#[tauri::command]
pub fn parse_dotenv(text: String) -> Vec<crate::dotenv::EnvEntryView> {
    crate::dotenv::parse(&text)
}

/// Create a new item in `vault` from typed form input.
///
/// Builds the canonical `ItemPayload` JSON from `input` (see
/// [`crate::item_input::build_payload`]) and sends it as the daemon's
/// `CreateItem`. Secret values in the input flow straight into the payload and
/// on to the daemon; the **response carries only the new item id** — no secret
/// value is echoed back. Returns the new item's hyphenated id.
#[tauri::command]
pub fn create_item(vault: String, input: NewItemInput) -> Result<String, String> {
    let profile = daemon::profile_string()?;
    let payload = item_input::build_payload(&input, None)?;
    let resp = daemon::call(&Request::CreateItem {
        profile,
        vault,
        payload,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        // CreateItem's Ok message is the new item id (see engine::handle).
        Response::Ok { message } => {
            message.ok_or_else(|| "the daemon did not return the new item id".to_string())
        }
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Update an existing item in `vault` from typed form input.
///
/// Fetches the item's current raw payload (`GetRawPayload`) so secret fields the
/// form did not change are **preserved** (an unedited/unrevealed secret is never
/// lost — [`crate::item_input::build_payload`] overlays the edited fields onto
/// the current ones), then sends the merged payload as `UpdateItem`. Returns
/// `()` on success — the response never echoes a secret value.
#[tauri::command]
pub fn update_item(vault: String, id: String, input: NewItemInput) -> Result<(), String> {
    let profile = daemon::profile_string()?;
    // Fetch the current raw payload to overlay onto (preserves unedited secrets).
    let resp = daemon::call(&Request::GetRawPayload {
        profile: profile.clone(),
        vault: vault.clone(),
        target: id.clone(),
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    let current = match resp {
        Response::RawPayload { payload, .. } => payload,
        other => return Err(format!("unexpected daemon response: {}", other.kind())),
    };

    let payload = item_input::build_payload(&input, Some(&current))?;
    let resp = daemon::call(&Request::UpdateItem {
        profile,
        vault,
        target: id,
        payload,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::Ok { .. } => Ok(()),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// List a vault's trashed items (metadata + titles only; no field values).
#[tauri::command]
pub fn list_trash(vault: String) -> Result<Vec<TrashEntryView>, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::ListTrash { profile, vault }).map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::TrashEntries { entries } => {
            Ok(entries.iter().map(model::trash_entry_view).collect())
        }
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Where the CLI/MCP guides in the Dev tab should point the reader.
///
/// Pure environment description: a profile path and, if we can find one, the
/// path of the `localpass` executable this install would use. **No session, no
/// vault, no secret** is involved — it is the same information `localpass
/// --profile` already prints, gathered so the Dev tab's registration snippet
/// names a real path instead of a hopeful bare command.
#[tauri::command]
pub fn dev_env() -> Result<model::DevEnvView, String> {
    let profile = daemon::profile_string()?;
    Ok(model::DevEnvView {
        profile,
        localpass_path: locate_localpass(),
    })
}

/// Locate the `localpass` CLI: a sibling of this executable first (the installed
/// side-by-side layout, and a dev target dir), then a bare-name `PATH` lookup.
/// Returns `None` when neither is found, and the UI then shows the bare command
/// with a note — better than printing a path that does not exist.
fn locate_localpass() -> Option<String> {
    #[cfg(windows)]
    const NAME: &str = "localpass.exe";
    #[cfg(not(windows))]
    const NAME: &str = "localpass";

    if let Ok(mut cur) = std::env::current_exe() {
        cur.pop();
        let sibling = cur.join(NAME);
        if sibling.is_file() {
            return Some(sibling.display().to_string());
        }
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(NAME))
        .find(|p| p.is_file())
        .map(|p| p.display().to_string())
}

/// The hard cap the GUI applies to an audit page, mirroring the daemon's own
/// [`lp_daemon::protocol::MAX_AUDIT_LIMIT`]. The Dev tab shows a *recent window*;
/// a full forensic read is `localpass audit`, which goes at the store directly.
const AUDIT_LIMIT_CAP: u32 = 1000;

/// Read this device's recent audit records for the Dev tab (PRD §4.9).
///
/// Metadata only — ids, kind labels, timestamps, and the caller attribution.
/// **No title and no secret value ever crosses here**: the audit log is
/// plaintext on disk and therefore stores ids rather than names, so the webview
/// resolves ids to titles itself against the unlocked vault
/// ([`crate::model::AuditRecordView`]). Needs an unlocked session; a locked
/// daemon answers `Locked`, which surfaces as the usual error string.
#[tauri::command]
pub fn audit_list(limit: Option<u32>) -> Result<Vec<model::AuditRecordView>, String> {
    let profile = daemon::profile_string()?;
    let limit = Some(limit.unwrap_or(AUDIT_LIMIT_CAP).clamp(1, AUDIT_LIMIT_CAP));
    let resp = daemon::call(&Request::AuditList {
        profile,
        limit,
        since: None,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::AuditRecords { records } => {
            Ok(records.iter().map(model::audit_record_view).collect())
        }
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Restore a trashed item out of the trash (the daemon forward-restores its
/// current version and drops the tombstone). Returns `()` on success.
#[tauri::command]
pub fn untrash_item(vault: String, id: String) -> Result<(), String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::UntrashItem {
        profile,
        vault,
        target: id,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::Ok { .. } => Ok(()),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Move an item to the trash (30-day retention — the daemon enforces the
/// window). Returns `()` on success.
#[tauri::command]
pub fn delete_item(vault: String, id: String) -> Result<(), String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::DeleteItem {
        profile,
        vault,
        target: id,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::Ok { .. } => Ok(()),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

// --- Devices & Sync (device pairing + vault sync) ------------------------
//
// Every command here is **secret-free**. Device identity strings and
// fingerprints are public (public keys + a hash). The vault-key share is sealed
// inside `lp-sync`; these commands only name a (public) device id. Sync alarms
// (quarantine/tamper) are surfaced as strings for the UI to show prominently —
// they are never swallowed. Trusting a device REQUIRES a fingerprint the user
// confirmed out-of-band; the daemon re-checks it (see `trust_device`).

/// Parse a pasted `LPDEV2-…` identity string and return its **fingerprint** so
/// the UI can show the user what to compare out-of-band before trusting.
///
/// This is a **pure, public** computation (no daemon, no session, no secret) —
/// it parses the string's embedded public keys and derives the same fingerprint
/// `lp-sync` uses everywhere, so there is exactly one fingerprint algorithm. It
/// is **display-only**: the actual trust decision goes through
/// [`trust_device`], where the daemon independently re-derives and re-checks the
/// fingerprint, so a wrong/stale preview here can never widen trust. Returns an
/// `Err` for a malformed string (wrong prefix, bad CRC, wrong length).
#[tauri::command]
pub fn preview_fingerprint(identity_string: String) -> Result<String, String> {
    lp_sync::identity::DeviceIdentity::from_export_string(&identity_string)
        .map(|id| id.fingerprint())
        .map_err(|_| "invalid device identity string".to_string())
}

/// Export this device's public identity (id, `LPDEV2-…` string, fingerprint) so
/// the user can hand it to another device. Nothing here is a secret.
#[tauri::command]
pub fn export_identity() -> Result<DeviceIdentityView, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::ExportIdentity { profile }).map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::DeviceIdentity {
            device_id,
            identity_string,
            fingerprint,
        } => Ok(DeviceIdentityView {
            device_id,
            identity_string,
            fingerprint,
        }),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Render **this device's** identity string as a QR code, returned as SVG
/// markup (`docs/specs/device-pairing.md` §3).
///
/// The QR encodes the `LPDEV2-…` string **verbatim** — byte-for-byte the value
/// [`export_identity`] returns and the same one the peer's paste box accepts —
/// so a scan and a paste converge on the identical
/// [`trust_device`] path. The QR is a transport for the string; it introduces no
/// new trust primitive, and scanning one must still require the out-of-band
/// fingerprint comparison before pinning (§3.3).
///
/// Rendering it crosses no secret boundary: the identity is public key material
/// only (device id + Ed25519/X25519 public keys + CRC).
///
/// # Errors
///
/// If the identity cannot be fetched, or the string cannot be encoded (it is far
/// below any QR capacity limit, so this is not reachable in practice).
#[tauri::command]
pub fn identity_qr_svg() -> Result<String, String> {
    let identity = export_identity()?;
    render_qr_svg(&identity.identity_string)
}

/// Encode `data` as a QR code and render it to SVG markup.
///
/// Fixed **dark-on-light** regardless of the app theme: an inverted QR (light
/// modules on a dark field) defeats many scanners, and the quiet zone must stay
/// light to be detected at all. The caller displays it on a white plate.
///
/// Error correction is the crate default (**level M**, ~15%), which is ample
/// here: the identity string carries its own CRC-32 and the user still compares
/// the fingerprint, so a corrupted scan is rejected rather than silently
/// yielding a wrong key (`device-pairing.md` §3.2).
fn render_qr_svg(data: &str) -> Result<String, String> {
    use qrcode::QrCode;
    use qrcode::render::svg;

    let code = QrCode::new(data.as_bytes()).map_err(|e| format!("could not encode QR: {e}"))?;
    Ok(code
        .render()
        .min_dimensions(240, 240)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .build())
}

/// Whether this build runs on a mobile target, i.e. whether the camera QR
/// scanner exists.
///
/// The scanner plugin is registered for mobile only (`lib.rs`), so the UI must
/// not offer a Scan button on desktop — the call would have no handler. Answered
/// from `cfg(mobile)` rather than sniffing the user agent, so the UI and the
/// registered plugin set can never disagree.
#[tauri::command]
#[must_use]
pub fn is_mobile() -> bool {
    cfg!(mobile)
}

/// List the trusted peer devices (label / fingerprint / when). All public.
#[tauri::command]
pub fn list_peers() -> Result<Vec<PeerView>, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::ListPeers { profile }).map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::Peers { peers } => Ok(peers
            .into_iter()
            .map(|p| PeerView {
                device_id: p.device_id,
                fingerprint: p.fingerprint,
                label: p.label,
                verified_at: p.verified_at,
            })
            .collect()),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Trust a peer device from its identity string, **after** the user confirmed
/// its fingerprint out-of-band.
///
/// The `expected_fingerprint` is the value the user compared against the other
/// device and confirmed (via the "fingerprints match" checkbox in the UI). It is
/// passed straight to the daemon, which **re-computes and re-checks** it against
/// the identity string and refuses on a mismatch or an empty confirmation — so
/// the confirmation is a server-side invariant, never client-only. This is the
/// security-critical pairing step; there is no auto-trust path.
#[tauri::command]
pub fn trust_device(
    identity_string: String,
    expected_fingerprint: String,
    label: Option<String>,
) -> Result<PeerView, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::TrustDevice {
        profile,
        identity_string,
        expected_fingerprint,
        label,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::PeerTrusted {
            device_id,
            fingerprint,
            label,
        } => Ok(PeerView {
            device_id,
            fingerprint,
            label,
            verified_at: 0,
        }),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Open or close **pairing mode** — the time-boxed (3-minute) window that must
/// be on for the daemon to accept trusting a **new** device (`device-pairing.md`
/// §4). Turning it off never affects an already-trusted device.
///
/// Nothing here is a secret. The daemon records the toggle in the local audit
/// log and enforces the window server-side; this command only flips it. An
/// unlocked session is required (a locked daemon answers with an error the UI
/// surfaces).
#[tauri::command]
pub fn set_pairing_mode(enabled: bool) -> Result<(), String> {
    let profile = daemon::profile_string()?;
    let resp =
        daemon::call(&Request::SetPairingMode { profile, enabled }).map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    Ok(())
}

/// The whole seconds remaining in the open pairing-mode window, or `None` when
/// pairing mode is off/expired (`device-pairing.md` §4). The UI fetches this on
/// mount and after toggling, then ticks it down locally, so the control flips to
/// OFF at zero. Reads the daemon `Status`; nothing secret crosses.
#[tauri::command]
pub fn pairing_mode_secs() -> Result<Option<u64>, String> {
    let profile = daemon::profile_string()?;
    // A passive read, like `status()` above — see the note there on why this is
    // never a keep-alive.
    let resp = daemon::call(&Request::Status {
        profile,
        keepalive: false,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::Status {
            pairing_mode_secs, ..
        } => Ok(pairing_mode_secs),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

// --- Agent-triggered autofill (`docs/specs/agent-fill.md`) ----------------

/// Open or close the **agent-fill arm window** — the time-boxed (3-minute)
/// window that must be on for an AI agent to have the browser extension fill a
/// login without the user's click (`agent-fill.md` §7).
///
/// `item_ids` is the **per-item scope** (§7): the window covers those items and
/// no others, and the daemon refuses to open a window that names none. It is
/// ignored when `on` is `false`. `vault` narrows id resolution to one vault.
///
/// Nothing here is a secret — ids only, in one direction. The daemon audits the
/// toggle and enforces both the window and the scope server-side; this command
/// only flips it. An unlocked session is required.
#[tauri::command]
pub fn set_agent_fill_mode(
    on: bool,
    item_ids: Vec<String>,
    vault: Option<String>,
) -> Result<(), String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::SetAgentFillMode {
        profile,
        on,
        item_ids,
        vault,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    Ok(())
}

/// The whole seconds remaining in the open agent-fill arm window, or `None`
/// when it is off/expired (`agent-fill.md` §7). The UI fetches this on mount
/// and after each toggle, then ticks it down locally, so the control flips to
/// OFF when the window lapses on its own. Reads the daemon `Status`; nothing
/// secret crosses.
#[tauri::command]
pub fn agent_fill_secs() -> Result<Option<u64>, String> {
    let profile = daemon::profile_string()?;
    // A passive read, like `pairing_mode_secs` above — never a keep-alive, so
    // a window left open does not hold the vault unlocked.
    let resp = daemon::call(&Request::Status {
        profile,
        keepalive: false,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::Status {
            agent_fill_secs, ..
        } => Ok(agent_fill_secs),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Whether this platform can show a native folder picker for the sync root
/// (Android only — see [`pick_sync_dir`]). The UI uses this to decide between a
/// "Choose folder" button and a plain path text box; desktop users type or paste
/// a path, which is the natural gesture there.
#[tauri::command]
#[must_use]
pub fn sync_dir_picker_available() -> bool {
    cfg!(target_os = "android")
}

/// **Android only.** Show the folder picker, keep durable access to the folder
/// the user chose, and return its `content://` URI for [`sync_setup`] /
/// [`sync_adopt`] — the same `dir` argument a desktop user types as a path.
/// `None` if the user cancelled.
///
/// Android scoped storage gives no other way to reach a shared folder: a picked
/// tree is a `content://` URI, not a path, and the sync engine addresses it
/// through the app's SAF backend (`safstore.rs`). Nothing secret is involved —
/// this only names a folder.
#[cfg(target_os = "android")]
#[tauri::command]
pub async fn pick_sync_dir(app: tauri::AppHandle) -> Result<Option<String>, String> {
    crate::safstore::pick_sync_dir(&app).await
}

/// Folder picking is Android-only (it exists because of Android scoped storage).
/// Desktop has no SAF, and no need for one — the folder is an ordinary path the
/// user types, or pastes from their file manager. The command stays registered
/// on every platform so the bridge's shape does not vary; the UI gates it on
/// [`sync_dir_picker_available`] and never calls this.
#[cfg(not(target_os = "android"))]
#[tauri::command]
#[allow(clippy::unnecessary_wraps)]
pub fn pick_sync_dir() -> Result<Option<String>, String> {
    Err(
        "choosing a folder through a picker is only available on Android; \
         type or paste the shared folder's path instead"
            .to_string(),
    )
}

/// Enroll `vault` for file-based sync under the shared folder `dir`. Both
/// machines watch the same folder; LocalPass encrypts everything, the folder is
/// untrusted.
#[tauri::command]
pub fn sync_setup(vault: String, dir: String) -> Result<(), String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::SyncSetup {
        profile,
        vault,
        dir,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::Ok { .. } => Ok(()),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Publish this device's ops for `vault` to the shared folder. No secret — ops
/// are ciphertext on the channel.
#[tauri::command]
pub fn sync_push(vault: String) -> Result<SyncPushView, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::SyncPush { profile, vault }).map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::SyncPushed {
            published,
            segments_written,
        } => Ok(SyncPushView {
            published,
            segments_written,
        }),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Verify + merge peers' ops for `vault` from the shared folder. Any alarms
/// (quarantine/tamper) are returned for the UI to surface prominently.
#[tauri::command]
pub fn sync_pull(vault: String) -> Result<SyncPullView, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::SyncPull { profile, vault }).map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::SyncPulled {
            applied,
            pending,
            key_imported,
            alarms,
        } => Ok(SyncPullView {
            applied,
            pending,
            key_imported,
            alarms,
        }),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// The per-device sync status for `vault` (seq marks + pending/quarantine).
#[tauri::command]
pub fn sync_status(vault: String) -> Result<SyncStatusView, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::SyncStatus { profile, vault }).map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::SyncStatus {
            enrolled,
            root,
            devices,
            pending,
            alarms,
        } => Ok(SyncStatusView {
            enrolled,
            root,
            devices: devices
                .into_iter()
                .map(|d| SyncDeviceView {
                    device_id: d.device_id,
                    is_self: d.is_self,
                    trusted: d.trusted,
                    local_seq: d.local_seq,
                    channel_seq: d.channel_seq,
                })
                .collect(),
            pending,
            alarms,
        }),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Seal `vault`'s key to a trusted peer device and ship it via the shared
/// folder. The key is sealed inside the daemon/engine; this command names only
/// the (public) device id.
#[tauri::command]
pub fn share_vault_to_device(vault: String, device_id: String) -> Result<(), String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::ShareVaultToDevice {
        profile,
        vault,
        device_id,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::Ok { .. } => Ok(()),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Adopt vaults shared to this device from the folder `dir`, then pull each so
/// its items materialize. Returns the adopted vaults + any alarms.
#[tauri::command]
pub fn sync_adopt(dir: String) -> Result<SyncAdoptView, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::SyncAdopt { profile, dir }).map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::SyncAdopted {
            adopted,
            applied_total,
            alarms,
            untrusted_shares,
            vault_folders,
            shares_for_other_devices,
            looks_like_vault_folder,
        } => Ok(SyncAdoptView {
            adopted: adopted
                .into_iter()
                .map(|a| AdoptedVaultView {
                    vault_id: a.vault_id,
                    name: a.name,
                })
                .collect(),
            applied_total,
            alarms,
            untrusted_shares,
            vault_folders,
            shares_for_other_devices,
            looks_like_vault_folder,
        }),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// List the announced-but-untrusted devices under `dir`'s `pairing/` folder
/// (`device-pairing.md` §5 — the typing-free pairing path). The daemon reads the
/// untrusted announce channel, filters out this device and every already-trusted
/// peer, and returns each remaining device with its fingerprint.
///
/// Nothing here is a secret, and nothing here pins: the announce channel is
/// untrusted (§5.2), so a row is only a discovery hint. Trusting still goes
/// through [`trust_device`] (with the fingerprint compare + pairing-mode gate),
/// exactly as for a pasted string. An empty/not-enrolled `dir` returns an empty
/// list rather than erroring, so the UI can call it whenever a folder is set.
#[tauri::command]
pub fn list_pending_devices(dir: String) -> Result<Vec<PendingDeviceView>, String> {
    let profile = daemon::profile_string()?;
    let resp =
        daemon::call(&Request::ListPendingDevices { profile, dir }).map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::PendingDevices { devices } => Ok(devices
            .into_iter()
            .map(|d| PendingDeviceView {
                device_id: d.device_id,
                identity_string: d.identity_string,
                fingerprint: d.fingerprint,
                label: d.label,
                announced_at: d.announced_at,
            })
            .collect()),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

// --- Nearby sync (`docs/specs/lan-transport.md`) ------------------------------
//
// Sync directly with a trusted device on the same Wi-Fi or Tailscale network:
// no shared folder. The service owns the socket, the handshake and the
// exchange; these commands only open/close the listen window, dial an address
// the user typed or scanned, and report what happened. Nothing secret crosses.

/// Open the "Sync with a nearby device" window: the service listens for one
/// session with a trusted device, for a few minutes. `peer` limits it to one
/// trusted device; `share` hands that device the named vaults' keys in the same
/// session (and needs `peer`). Returns the address to show. While an AI agent
/// is connected this needs the master password first.
#[tauri::command]
pub fn nearby_listen(
    peer: Option<String>,
    share: Vec<String>,
) -> Result<model::NearbyListeningView, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::NearbyListen {
        profile,
        bind: None,
        port: None,
        timeout_secs: None,
        peer,
        share,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::NearbyListening {
            addresses,
            port,
            expires_in_secs,
        } => Ok(model::NearbyListeningView {
            addresses,
            port,
            expires_in_secs,
        }),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// The listen window's state and the last outcome. A passive read: it never
/// resets the idle auto-lock, so the screen may poll it while the window is
/// open (LESSONS 2026-10-21).
#[tauri::command]
pub fn nearby_status() -> Result<model::NearbyStatusView, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::NearbyStatus { profile }).map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::NearbyStatus {
            listening,
            addresses,
            port,
            expires_in_secs,
            last,
        } => Ok(model::NearbyStatusView {
            listening,
            addresses,
            port,
            expires_in_secs,
            last: last.map(model::nearby_outcome_view),
        }),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Close the listen window now.
#[tauri::command]
pub fn nearby_stop() -> Result<(), String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::NearbyStop { profile }).map_err(|e| e.to_string())?;
    check_response_error(&resp)
}

/// Connect to a device that is waiting at `addr` (an IP, optionally `:port`)
/// and sync. Async and off the main thread: the session runs until both sides
/// are done, which can take a while for a first sync.
#[tauri::command]
pub async fn nearby_connect(
    addr: String,
    peer: Option<String>,
    share: Vec<String>,
) -> Result<model::NearbyReportView, String> {
    let profile = daemon::profile_string()?;
    let request = Request::NearbyConnect {
        profile,
        addr,
        peer,
        share,
    };
    let resp = blocking(move || daemon::call(&request))
        .await?
        .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::NearbySynced { report } => Ok(model::nearby_report_view(report)),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// The QR payload prefix for a listen address, so a scan can tell it apart
/// from a device-identity QR (`LPDEV2-…`).
pub const NEARBY_QR_PREFIX: &str = "LPNEAR1-";

/// Render a listen address as a QR code for the other device to scan
/// (`lan-transport.md` §8.2). Only a local-network `IP:port` is encoded: the
/// command refuses anything else, so it cannot be used to render arbitrary
/// text. The QR grants nothing — the handshake authenticates whoever answers.
#[tauri::command]
pub fn nearby_address_qr_svg(address: String) -> Result<String, String> {
    let addr = lp_daemon::nearby::parse_peer_address(&address)?;
    render_qr_svg(&format!("{NEARBY_QR_PREFIX}{addr}"))
}

// --- Attachments ---------------------------------------------------------
//
// PATH-BASED, no blob bytes cross the command boundary. `add_attachment` passes
// a SOURCE file path the daemon reads itself; `get_attachment` passes a DEST
// file path the daemon writes itself. The attachment plaintext therefore NEVER
// enters the webview and never crosses this command surface — the bytes travel
// daemon↔disk only. This is a STRONGER boundary than `reveal_field` (whose
// secret value does cross into JS). `list_attachments` returns only metadata
// (id, filename, size). `get_item` masking and the secret boundary are
// untouched by any of these.

/// Attach a file to an item. `source_path` is the file the user picked in the
/// native open dialog; the daemon reads it and stores it encrypted. When
/// `filename` is `None`/empty the daemon derives it from the source's base name.
/// Returns the new attachment's `{id, filename, size}` — no blob bytes.
#[tauri::command]
pub fn add_attachment(
    vault: String,
    item: String,
    source_path: String,
    filename: Option<String>,
) -> Result<model::AttachmentView, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::AddAttachment {
        profile,
        vault,
        item,
        source_path,
        filename: filename.unwrap_or_default(),
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        // The add response carries the id + filename; the daemon does not echo
        // the size (it would mean a second query). The frontend refreshes the
        // full list right after adding, which carries the exact stored size, so
        // `size` here is a placeholder the refresh replaces. Kept in the view
        // shape so `add`/`list` return one uniform type.
        Response::Attachment {
            attachment_id,
            filename,
        } => Ok(model::AttachmentView {
            id: attachment_id,
            filename,
            size: 0,
        }),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// List an item's attachments (`{id, filename, size}` each). No blob bytes.
#[tauri::command]
pub fn list_attachments(vault: String, item: String) -> Result<Vec<model::AttachmentView>, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::ListAttachments {
        profile,
        vault,
        item,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::Attachments { attachments } => Ok(attachments
            .into_iter()
            .map(|a| model::AttachmentView {
                id: a.attachment_id,
                filename: a.filename,
                size: a.size,
            })
            .collect()),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Save (decrypt to disk) one attachment. `dest_path` is the destination the
/// user picked in the native save dialog; the daemon writes the plaintext there
/// itself. Refuses to overwrite an existing file unless `force` is set — the
/// frontend re-calls with `force = true` after a confirm. The response carries
/// only the filename + byte count; **the bytes never enter the webview**.
#[tauri::command]
pub fn get_attachment(
    vault: String,
    item: String,
    id: String,
    dest_path: String,
    force: bool,
) -> Result<model::AttachmentSavedView, String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::GetAttachment {
        profile,
        vault,
        item,
        attachment_id: id,
        dest_path,
        force,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::AttachmentSaved {
            filename,
            bytes_written,
        } => Ok(model::AttachmentSavedView {
            filename,
            bytes_written,
        }),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

/// Remove one attachment by id. Returns `()` on success.
#[tauri::command]
pub fn delete_attachment(vault: String, item: String, id: String) -> Result<(), String> {
    let profile = daemon::profile_string()?;
    let resp = daemon::call(&Request::DeleteAttachment {
        profile,
        vault,
        item,
        attachment_id: id,
    })
    .map_err(|e| e.to_string())?;
    check_response_error(&resp)?;
    match resp {
        Response::Ok { .. } => Ok(()),
        other => Err(format!("unexpected daemon response: {}", other.kind())),
    }
}

impl SessionState {
    /// A secret-free message for the error-state variants (used when we need a
    /// `String` rather than a `SessionState`).
    fn error_message(&self) -> String {
        match self {
            SessionState::NoDaemon => "no LocalPass daemon is running".into(),
            SessionState::NoAccount { .. } => "no account exists yet".into(),
            SessionState::Error { message } => message.clone(),
            _ => "unexpected state".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_err_state_maps_notrunning_to_nodaemon() {
        assert_eq!(
            daemon_err_state(&DaemonError::NotRunning),
            SessionState::NoDaemon
        );
        assert_eq!(
            daemon_err_state(&DaemonError::Transport("x".into())),
            SessionState::Error {
                message: "x".into()
            }
        );
    }

    #[test]
    fn check_response_error_maps_error_variants() {
        assert!(check_response_error(&Response::Locked).is_err());
        assert!(
            check_response_error(&Response::Error {
                auth: true,
                message: "wrong password".into()
            })
            .is_err()
        );
        assert!(check_response_error(&Response::Pong).is_ok());
    }

    #[test]
    fn the_address_qr_only_encodes_a_local_network_address() {
        let svg = nearby_address_qr_svg("192.168.1.20:47823".into()).unwrap();
        assert!(svg.contains("<svg"));
        assert!(nearby_address_qr_svg("100.101.102.103".into()).is_ok());
        assert!(nearby_address_qr_svg("8.8.8.8:47823".into()).is_err());
        assert!(nearby_address_qr_svg("laptop.local".into()).is_err());
        assert!(nearby_address_qr_svg("LPDEV2-abc".into()).is_err());
    }

    #[test]
    fn generate_commands_are_pure_and_work() {
        let p = generate_password(20, true).unwrap();
        assert_eq!(p.secret.chars().count(), 20);
        let pp = generate_passphrase(4, "-".into()).unwrap();
        assert_eq!(pp.secret.split('-').count(), 4);
    }

    /// A real identity string must fit in a QR at the default EC level. This is
    /// the only failure mode `render_qr_svg` actually has (capacity), so pin it
    /// against a full-length payload rather than a toy one:
    /// `LPDEV2-` + unpadded base64url of the 1,300-byte payload occupies 1,741 bytes.
    #[test]
    fn renders_a_qr_for_a_full_length_identity_string() {
        let identity = format!("LPDEV2-{}", "a".repeat(1734));
        assert_eq!(
            identity.len(),
            1741,
            "payload must match the real wire length"
        );

        let svg = super::render_qr_svg(&identity).expect("hybrid identity fits in QR capacity");

        // The renderer prepends an XML prolog (`<?xml …?><svg …`), which is a
        // valid SVG document and fine inside the `data:` URI the UI builds.
        assert!(
            svg.contains("<svg"),
            "expected SVG markup, got: {:.60}",
            svg
        );
        assert!(svg.contains("</svg>"), "SVG must be closed");
        // It lands in an <img> via a data: URI, never {@html} — but assert the
        // renderer never emits script anyway, so that stays true if it moves.
        assert!(!svg.contains("<script"), "QR SVG must never carry script");
    }
}
