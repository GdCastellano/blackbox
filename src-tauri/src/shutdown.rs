//! Windows session-end listener (S6).
//!
//! When Windows shuts down, restarts or logs the user off, tao answers
//! `WM_ENDSESSION` by calling `std::process::exit(0)` directly, so
//! `RunEvent::Exit` never runs and the session would stay `ACTIVE` (and be
//! reported as a sudden shutdown on the next boot). This module owns a hidden
//! top-level window on a dedicated thread that receives the documented
//! `WM_QUERYENDSESSION` / `WM_ENDSESSION` notifications:
//!
//! * `WM_QUERYENDSESSION`: marks the session `CLEAN_SHUTDOWN` — Windows waits
//!   for every top-level window's answer before sending `WM_ENDSESSION`, so
//!   the marker is durable before any window (tao's included) can exit the
//!   process;
//! * `WM_ENDSESSION` with `wParam = TRUE`: closes anomalies still open;
//! * `WM_ENDSESSION` with `wParam = FALSE` (shutdown canceled): restores the
//!   session to `ACTIVE`.

use std::sync::OnceLock;

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{GetLastError, HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassExW,
    TranslateMessage, MSG, WINDOW_EX_STYLE, WINDOW_STYLE, WM_ENDSESSION, WM_QUERYENDSESSION,
    WNDCLASSEXW,
};

use crate::models::now_ms;
use crate::storage::{repository, Db};

const CLASS_NAME: PCWSTR = w!("BlackBoxShutdownListener");
const WINDOW_TITLE: PCWSTR = w!("BlackBox shutdown listener");

struct ListenerState {
    db: Db,
    session_id: i64,
}

static STATE: OnceLock<ListenerState> = OnceLock::new();

/// Spawns the hidden window that watches clean Windows shutdown/logoff
/// notifications. A failure is logged and never blocks startup.
pub fn spawn_listener(db: Db, session_id: i64) {
    if STATE.set(ListenerState { db, session_id }).is_err() {
        log::warn!("el listener de apagado de Windows ya estaba iniciado");
        return;
    }
    match std::thread::Builder::new()
        .name("blackbox-shutdown".into())
        .spawn(listener_thread)
    {
        Ok(_) => {}
        Err(err) => log::warn!("no se pudo iniciar el listener de apagado de Windows: {err}"),
    }
}

fn listener_thread() {
    unsafe {
        let hinstance = match GetModuleHandleW(None) {
            Ok(module) => HINSTANCE::from(module),
            Err(err) => {
                log::warn!("listener de apagado: GetModuleHandleW falló: {err}");
                return;
            }
        };
        let class = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(shutdown_wndproc),
            hInstance: hinstance,
            lpszClassName: CLASS_NAME,
            ..Default::default()
        };
        if RegisterClassExW(&class) == 0 {
            log::warn!(
                "listener de apagado: RegisterClassExW falló ({:?})",
                GetLastError()
            );
            return;
        }
        if let Err(err) = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            CLASS_NAME,
            WINDOW_TITLE,
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            None,
            None,
            Some(hinstance),
            None,
        ) {
            log::warn!("listener de apagado: CreateWindowExW falló: {err}");
            return;
        }
        log::info!("listener de apagado limpio de Windows activo");

        let mut msg = MSG::default();
        loop {
            let result = GetMessageW(&mut msg, None, 0, 0);
            if result.0 <= 0 {
                break;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

unsafe extern "system" fn shutdown_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_QUERYENDSESSION => {
            mark_clean("Windows inició un apagado/cierre de sesión");
            LRESULT(1)
        }
        WM_ENDSESSION => {
            if wparam.0 != 0 {
                finish_session_end();
            } else {
                restore_active("Windows canceló el apagado");
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn mark_clean(reason: &str) {
    let Some(state) = STATE.get() else {
        return;
    };
    match state.db.lock() {
        Ok(conn) => match repository::mark_session_clean(&conn, state.session_id, now_ms()) {
            Ok(changed) if changed > 0 => {
                log::info!(
                    "{reason}: sesión {} marcada CLEAN_SHUTDOWN",
                    state.session_id
                );
            }
            Ok(_) => {}
            Err(err) => log::error!("no se pudo marcar la sesión como CLEAN_SHUTDOWN: {err}"),
        },
        Err(err) => log::error!("base de datos no disponible al apagarse Windows: {err}"),
    }
}

fn finish_session_end() {
    let Some(state) = STATE.get() else {
        return;
    };
    match state.db.lock() {
        Ok(conn) => {
            if let Err(err) = repository::close_open_anomalies(&conn, state.session_id, now_ms()) {
                log::warn!(
                    "no se pudieron cerrar las anomalías abiertas al apagarse Windows: {err}"
                );
            }
            log::info!("Windows completó el apagado de la sesión {}", state.session_id);
        }
        Err(err) => log::error!("base de datos no disponible al apagarse Windows: {err}"),
    }
}

fn restore_active(reason: &str) {
    let Some(state) = STATE.get() else {
        return;
    };
    match state.db.lock() {
        Ok(conn) => match repository::restore_session_active(&conn, state.session_id) {
            Ok(changed) if changed > 0 => {
                log::info!("{reason}: sesión {} vuelve a ACTIVE", state.session_id);
            }
            Ok(_) => {}
            Err(err) => log::warn!("no se pudo restaurar la sesión ACTIVE: {err}"),
        },
        Err(err) => log::error!("base de datos no disponible tras cancelarse el apagado: {err}"),
    }
}
