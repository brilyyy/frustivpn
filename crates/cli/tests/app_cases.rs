//! Replays the recorded CLI cases (tests/cases) against the built binary: `cargo nextest run`.
#[test]
fn app_cases() {
    trycmd::TestCases::new()
        .register_bin("frustivpn", trycmd::cargo::cargo_bin!("frustivpn"))
        .case("tests/cases/*.toml");
}
