// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! The library uses its own crypto provider, whatever the program around it
//! installed or built in. Alone in its file: the process default is set once
//! per process.

use ratls_client::{ConnectOptions, KeyExchange, RaTlsClient};

/// With a process default no TLS configuration can be built from, a
/// connection still gets as far as the network.
#[test]
fn the_process_default_provider_is_not_used() {
    let mut unusable = rustls::crypto::aws_lc_rs::default_provider();
    unusable.cipher_suites.clear();
    unusable.install_default().unwrap();

    // A port nothing listens on: bound, then released.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    for key_exchange in [KeyExchange::Prefer, KeyExchange::RequireHybrid] {
        let opts = ConnectOptions {
            key_exchange,
            ..ConnectOptions::default()
        };
        let err = match RaTlsClient::connect_with("127.0.0.1", port, opts) {
            Ok(_) => panic!("nothing listens on the port"),
            Err(e) => e,
        };
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::ConnectionRefused,
            "{key_exchange:?}: {err}"
        );
    }
}
