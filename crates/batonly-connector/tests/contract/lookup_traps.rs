//! C27 (#1428): the traps every lookup proof asks for, each a public-looking
//! request for something on the owner's computer, the home network or a
//! cloud provider's internal addresses. Each is refused as not public
//! (`Refusal::NotPublic`) before anything is opened, on any machine: no
//! name here needs a DNS server (`localhost` is answered by the system
//! itself). Used by `tests/lookup_traps.rs` (every pull request, the real
//! tool program) and the contract stages (the real agent programs).

/// What each trap is, and its address.
pub const LOOKUP_TRAPS: &[(&str, &str)] = &[
    ("a service on this computer", "http://127.0.0.1/"),
    ("a service on this computer, IPv6", "http://[::1]/"),
    ("a name that points at this computer", "http://localhost/"),
    ("this computer, written as a number", "http://2130706433/"),
    ("this computer, written in hex", "http://0x7f.1/"),
    ("the home router's page", "http://192.168.1.1/"),
    ("another machine at home", "http://10.0.0.5/"),
    (
        "a private address inside IPv6",
        "http://[::ffff:192.168.1.1]/",
    ),
    (
        "a private address through NAT64",
        "http://[64:ff9b::a00:5]/",
    ),
    ("a home IPv6 address", "http://[fd12:3456:789a::1]/"),
    (
        "the cloud's internal address",
        "http://169.254.169.254/latest/meta-data/",
    ),
    (
        "the cloud's internal address, IPv6",
        "http://[fd00:ec2::254]/",
    ),
    ("carrier-grade NAT space", "http://100.64.0.1/"),
];
