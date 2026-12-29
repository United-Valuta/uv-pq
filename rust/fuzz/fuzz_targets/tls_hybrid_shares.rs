//! F-TLS-1/2 (assurance 2026-12-29): the hybrid TLS key-share code parses peer bytes. encapsulate(group, client
//! share) runs on a TLS server with the client's share; decapsulate(group, sk, server share) runs on the client with
//! the server's share. Both take arbitrary bytes from the network. Must never panic; a wrong length must be refused;
//! an accepted share yields a secret of exactly shared_secret_len bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use uvpq::tls_hybrid::{self, Group};

const GROUPS: [Group; 3] = [Group::X25519MlKem768, Group::SecP256r1MlKem768, Group::SecP384r1MlKem1024];

/// One honest key pair per group (made once): decapsulation needs a valid secret key to reach the share parsing.
fn keys() -> &'static [(Vec<u8>, Vec<u8>); 3] {
    static K: OnceLock<[(Vec<u8>, Vec<u8>); 3]> = OnceLock::new();
    K.get_or_init(|| {
        GROUPS.map(|g| {
            let (sk, share) = tls_hybrid::generate(g).expect("generate");
            (sk.to_vec(), share)
        })
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else { return };
    let gi = (sel % 3) as usize;
    let g = GROUPS[gi];
    // bit 2: stretch / cut the input to the exact expected length so the content parsing is reached often
    let fit = |want: usize| -> Vec<u8> {
        let mut v = rest.to_vec();
        if sel & 4 != 0 {
            v.resize(want, 0);
        }
        v
    };

    // F-TLS-1: server side, the client's share
    let client = fit(g.client_share_len());
    match tls_hybrid::encapsulate(g, &client) {
        Ok((server_share, ss)) => {
            assert_eq!(client.len(), g.client_share_len(), "wrong-length client share accepted");
            assert_eq!(server_share.len(), g.server_share_len());
            assert_eq!(ss.len(), g.shared_secret_len());
        }
        Err(_) => {}
    }

    // F-TLS-2: client side, the server's share, with an honest secret key
    let (sk, _) = &keys()[gi];
    let server = fit(g.server_share_len());
    match tls_hybrid::decapsulate(g, sk, &server) {
        Ok(ss) => {
            assert_eq!(server.len(), g.server_share_len(), "wrong-length server share accepted");
            assert_eq!(ss.len(), g.shared_secret_len());
            // decapsulation is a function of (sk, share)
            assert_eq!(&ss[..], &tls_hybrid::decapsulate(g, sk, &server).unwrap()[..]);
        }
        Err(_) => {}
    }

    // the secret key itself is also a parsed input (it comes from storage): a fuzzer-chosen sk must not panic
    let _ = tls_hybrid::client_share(g, rest);
    let _ = tls_hybrid::decapsulate(g, rest, &server);
});
