/// Every fallible operation in the crate returns this error.
#[derive(Debug, thiserror::Error)]
pub enum MeshError {
    #[error("login refused")]
    Refused,
    #[error("credential: {0}")]
    Credential(String),
    #[error("proof: {0}")]
    Proof(String),
    #[error("encoding: {0}")]
    Encoding(String),
    #[error("edhoc: {0}")]
    Edhoc(String),
    #[error("signature: {0}")]
    Signature(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

impl From<zkryptium::errors::Error> for MeshError {
    fn from(e: zkryptium::errors::Error) -> Self {
        MeshError::Credential(format!("{e:?}"))
    }
}
