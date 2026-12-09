//! Replays the recorded CLI cases (tests/cases) against the built binary: `cargo nextest run`.
#![cfg(unix)] // the recorded cases and argv scrubbing are unix-only
#[test]
fn app_cases() {
    trycmd::TestCases::new()
        // Never read the developer's real config; a fixed path keeps the messages stable.
        .env("FRUSTIVPN_SYSCONFDIR", "/nonexistent-sysconf")
        .register_bin("frustivpn", trycmd::cargo::cargo_bin!("frustivpn"))
        .case("tests/cases/*.toml");
}
