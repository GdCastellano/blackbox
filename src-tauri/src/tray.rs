//! Tray menu labels in Spanish / English (desktop UI language support).
//!
//! The tray is built before any webview exists, so the initial labels follow
//! the Windows UI language. Once the UI loads (and whenever the user switches
//! language in Settings) the `set_tray_language` command re-labels the same
//! menu items in place.

use tauri::menu::MenuItem;
use tauri::Wry;

/// Tray copy for one supported language.
pub struct TrayTexts {
    pub open: &'static str,
    pub bookmark: &'static str,
    pub quit: &'static str,
    pub tooltip: &'static str,
}

/// Returns Spanish copy unless `lang` is exactly `"en"`.
pub fn tray_texts(lang: &str) -> TrayTexts {
    if lang == "en" {
        TrayTexts {
            open: "Open BlackBox",
            bookmark: "Bookmark moment (BlackBox)",
            quit: "Quit",
            tooltip: "BlackBox — telemetry monitor",
        }
    } else {
        TrayTexts {
            open: "Abrir BlackBox",
            bookmark: "Marcar momento (Caja Negra)",
            quit: "Salir",
            tooltip: "BlackBox — monitor de telemetría",
        }
    }
}

/// Maps the primary Windows UI language to one of the supported languages.
pub fn system_language() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        let lang_id = unsafe { windows::Win32::Globalization::GetUserDefaultUILanguage() };
        // LANGID primary-language mask; 0x0A is Spanish.
        if (lang_id & 0x03ff) == 0x0a {
            "es"
        } else {
            "en"
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        "en"
    }
}

/// Handles to the tray menu items so the frontend can re-label them live.
#[derive(Clone)]
pub struct TrayMenu {
    pub open: MenuItem<Wry>,
    pub bookmark: MenuItem<Wry>,
    pub quit: MenuItem<Wry>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_texts_switch_between_spanish_and_english() {
        let es = tray_texts("es");
        assert_eq!(es.open, "Abrir BlackBox");
        assert_eq!(es.bookmark, "Marcar momento (Caja Negra)");
        assert_eq!(es.quit, "Salir");
        let en = tray_texts("en");
        assert_eq!(en.open, "Open BlackBox");
        assert_eq!(en.bookmark, "Bookmark moment (BlackBox)");
        assert_eq!(en.quit, "Quit");
        assert_ne!(es.tooltip, en.tooltip);
        // Unknown codes fall back to Spanish (the historical default).
        assert_eq!(tray_texts("fr").quit, es.quit);
    }
}
