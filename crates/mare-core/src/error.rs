use thiserror::Error;

/// Errors returned by `mare-core` operations.
#[derive(Debug, Error)]
pub enum MareError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("YAML error: {0}")]
    Yaml(String),

    #[error("schema error: {0}")]
    Schema(String),

    #[error("container error: {0}")]
    Container(String),

    #[error("compression error: {0}")]
    Compression(String),

    #[error("integrity error: {0}")]
    Integrity(String),

    #[error("template error: {0}")]
    Template(String),

    #[error("TavernCard error: {0}")]
    TavernCard(String),

    #[error("AICC bundle error: {0}")]
    Aicc(String),
}
