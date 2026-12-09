//! Replays the recorded CLI cases (rust/app-cases) against the built binary: `cargo nextest run`.
#[test]
fn app_cases() {
    trycmd::TestCases::new()
        .register_bin("openfortivpn", trycmd::cargo::cargo_bin!("openfortivpn"))
        .case("../app-cases/*.toml");
}
