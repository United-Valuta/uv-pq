//! KEM suite dispatch: one place that maps a suite id to its implementation.
//! Policy is checked by the caller; an unknown id is `Error::Suite`.

use zeroize::Zeroizing;

use crate::suites::{KEM_FRODO1344_MLKEM1024_P384, KEM_MLKEM1024, KEM_MLKEM1024_P384, KEM_XWING};
use crate::{frodo1344_mlkem1024_p384 as frodo, kem, mlkem1024, mlkem1024_p384, Error};

pub fn public_key_bytes(suite: u16) -> Result<usize, Error> {
    match suite {
        KEM_XWING => Ok(kem::PUBLIC_KEY_BYTES),
        KEM_MLKEM1024_P384 => Ok(mlkem1024_p384::PUBLIC_KEY_BYTES),
        KEM_MLKEM1024 => Ok(mlkem1024::PUBLIC_KEY_BYTES),
        KEM_FRODO1344_MLKEM1024_P384 => Ok(frodo::PUBLIC_KEY_BYTES),
        _ => Err(Error::Suite(suite)),
    }
}

pub fn ciphertext_bytes(suite: u16) -> Result<usize, Error> {
    match suite {
        KEM_XWING => Ok(kem::CIPHERTEXT_BYTES),
        KEM_MLKEM1024_P384 => Ok(mlkem1024_p384::CIPHERTEXT_BYTES),
        KEM_MLKEM1024 => Ok(mlkem1024::CIPHERTEXT_BYTES),
        KEM_FRODO1344_MLKEM1024_P384 => Ok(frodo::CIPHERTEXT_BYTES),
        _ => Err(Error::Suite(suite)),
    }
}

pub fn public_key(suite: u16, sk: &[u8]) -> Result<Vec<u8>, Error> {
    match suite {
        KEM_XWING => kem::public_key(sk),
        KEM_MLKEM1024_P384 => mlkem1024_p384::public_key(sk),
        KEM_MLKEM1024 => mlkem1024::public_key(sk),
        KEM_FRODO1344_MLKEM1024_P384 => frodo::public_key(sk),
        _ => Err(Error::Suite(suite)),
    }
}

pub fn generate(suite: u16) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), Error> {
    match suite {
        KEM_XWING => Ok(kem::generate()),
        KEM_MLKEM1024_P384 => Ok(mlkem1024_p384::generate()),
        KEM_MLKEM1024 => Ok(mlkem1024::generate()),
        KEM_FRODO1344_MLKEM1024_P384 => Ok(frodo::generate()),
        _ => Err(Error::Suite(suite)),
    }
}

pub fn encapsulate(suite: u16, pk: &[u8]) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), Error> {
    match suite {
        KEM_XWING => kem::encapsulate(pk),
        KEM_MLKEM1024_P384 => mlkem1024_p384::encapsulate(pk),
        KEM_MLKEM1024 => mlkem1024::encapsulate(pk),
        KEM_FRODO1344_MLKEM1024_P384 => frodo::encapsulate(pk),
        _ => Err(Error::Suite(suite)),
    }
}

pub fn decapsulate(suite: u16, ct: &[u8], sk: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    match suite {
        KEM_XWING => kem::decapsulate(ct, sk),
        KEM_MLKEM1024_P384 => mlkem1024_p384::decapsulate(ct, sk),
        KEM_MLKEM1024 => mlkem1024::decapsulate(ct, sk),
        KEM_FRODO1344_MLKEM1024_P384 => frodo::decapsulate(ct, sk),
        _ => Err(Error::Suite(suite)),
    }
}
