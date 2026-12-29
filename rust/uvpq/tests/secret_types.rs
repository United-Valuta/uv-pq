//! Zeroization audit, compile-time part (2026-12-27). The public types that own secret material must not
//! implement Clone or Debug: Clone would leave an unwiped copy behind, Debug could print key bytes into logs.
//! Each check compiles only while the type does NOT implement the trait (the "ambiguous impl" technique:
//! with a second blanket impl the type parameter cannot be inferred, so the build fails). If someone adds
//! `#[derive(Clone)]` or `#[derive(Debug)]` to one of these types, this file stops compiling.
//! The runtime part (heap wiped after drop) is tests/zeroize_heap.rs.

#![allow(dead_code)]

trait NotClone<A> {
    fn check() {}
}
impl<T: ?Sized> NotClone<()> for T {}
struct IsClone;
impl<T: ?Sized + Clone> NotClone<IsClone> for T {}

trait NotDebug<A> {
    fn check() {}
}
impl<T: ?Sized> NotDebug<()> for T {}
struct IsDebug;
impl<T: ?Sized + core::fmt::Debug> NotDebug<IsDebug> for T {}

macro_rules! secret_type {
    ($($t:ty),+ $(,)?) => {
        $(
            let _ = <$t as NotClone<_>>::check;
            let _ = <$t as NotDebug<_>>::check;
        )+
    };
}

#[test]
fn secret_owning_types_are_neither_clone_nor_debug() {
    secret_type!(
        uvpq::objects::SecretKey,
        uvpq::keys::Keyring,
        uvpq::envelope::Opened,
        uvpq::mlkem_backend::l768::DecapKey,
        uvpq::mlkem_backend::l1024::DecapKey,
    );
}

#[test]
fn secret_owning_types_wipe_on_drop() {
    // Every one of these needs drop glue: Zeroizing fields or an explicit Drop that wipes (mlkem_backend::Dk).
    assert!(core::mem::needs_drop::<uvpq::objects::SecretKey>());
    assert!(core::mem::needs_drop::<uvpq::envelope::Opened>());
    assert!(core::mem::needs_drop::<uvpq::mlkem_backend::l768::DecapKey>());
    assert!(core::mem::needs_drop::<uvpq::mlkem_backend::l1024::DecapKey>());
}
