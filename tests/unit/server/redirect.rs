use super::{AllowedHosts, parse_host_header};

#[test]
fn accepts_only_complete_ipv6_hosts_with_valid_optional_ports() {
    for raw in ["[::1]", "[::1]:8443"] {
        assert_eq!(parse_host_header(raw).as_deref(), Ok("[::1]"));
    }
    for raw in ["[::1", "[::1]extra", "[]", "[::1]:0", "[::1]:65536", "[é]"] {
        assert!(parse_host_header(raw).is_err(), "{raw}");
    }
}

/// Detects a redirect that reflects a name the certificate does not cover.
#[test]
fn redirects_only_to_names_in_the_certificate() {
    let names = ["example.test", "*.wild.test", "10.1.2.3", "fd00::1"].map(str::to_owned);
    let hosts = AllowedHosts::new([0, 0, 0, 0].into(), &names);
    for host in [
        "localhost",
        "example.test",
        "a.wild.test",
        "10.1.2.3",
        "[fd00::1]",
    ] {
        assert!(hosts.contains(host), "{host}");
    }
    for host in ["evil.test", "a.example.test", "a.b.wild.test", "wild.test"] {
        assert!(!hosts.contains(host), "{host}");
    }
}
