use crate::{prelude::*, Hasher};

#[derive(Clone, Debug)]
pub struct Blake3Algorithm {}

/// ['Hasher'] crate::Hasher
impl Hasher for Blake3Algorithm {
    type Hash = [u8; 32];
    fn hash(data: &[u8]) -> Self::Hash {
        let mut hasher = blake3::Hasher::new();

        hasher.update(&data);
        let hashed = hasher.finalize();

        hashed.into()
    }
}
