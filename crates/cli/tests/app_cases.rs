//! Replays the recorded CLI cases (tests/cases) against the built binary: `cargo nextest run`.
#[test]
fn app_cases() {
    trycmd::TestCases::new()
        .register_bin("openfortivpn", trycmd::cargo::cargo_bin!("openfortivpn"))
        .case("tests/cases/*.toml");
}
