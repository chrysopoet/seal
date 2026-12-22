//! Consumer decisions contain locations and counts only.

use touchmark::{ChainError, Checked, Error};

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Accept(usize),
    UnexpectedSigner,
    InspectField(&'static str),
    InspectSealField(&'static str),
    RejectSeal,
    InspectEvent(usize),
    RejectRecord,
}

pub fn decide(result: Result<&Checked<'_>, ChainError>, expected: &str) -> Decision {
    match result {
        Ok(record) if record.public_key == expected => Decision::Accept(record.events.len()),
        Ok(_) => Decision::UnexpectedSigner,
        Err(ChainError::Malformed { field }) => Decision::InspectField(field),
        Err(ChainError::Seal(Error::Malformed { field })) => Decision::InspectSealField(field),
        Err(ChainError::Seal(_)) => Decision::RejectSeal,
        Err(ChainError::Broken { index }) => Decision::InspectEvent(index),
        Err(ChainError::Head) => Decision::RejectRecord,
    }
}
