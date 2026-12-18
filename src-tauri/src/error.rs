use serde::Serialize;

/// Unified backend error. Implements `Serialize` so Tauri commands can return
/// `Result<T, AppError>` and the frontend receives a readable string.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("error de base de datos: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("error de E/S: {0}")]
    Io(#[from] std::io::Error),
    #[error("error de serialización: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("error de la API de Windows: {0}")]
    Windows(#[from] windows::core::Error),
    #[error("error de WMI: {0}")]
    Wmi(String),
    #[error("no encontrado: {0}")]
    NotFound(String),
    #[error("entrada inválida: {0}")]
    InvalidInput(String),
    #[error("error interno: {0}")]
    Internal(String),
}

impl Serialize for AppError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl From<tauri::Error> for AppError {
    fn from(value: tauri::Error) -> Self {
        AppError::Internal(format!("tauri: {value}"))
    }
}

pub type AppResult<T> = Result<T, AppError>;
