//! Isolated integration test for headless CLI artifact generation (`simple_generator`).
//!
//! Lives in its own test binary so `std::env::set_current_dir` cannot race with
//! other integration tests running in parallel.

use std::fs;
use std::sync::Arc;

use subconverter_rs::config::Settings;
use subconverter_rs::server::generator_cli::simple_generator;
use subconverter_rs::server::AppState;
use tokio::sync::RwLock;

#[tokio::test]
async fn simple_generator_covers_error_codes_and_success() {
    let orig_dir = std::env::current_dir().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    std::env::set_current_dir(tmp.path()).unwrap();

    let state = Arc::new(RwLock::new(AppState::new(Settings {
        api_mode: false,
        generate_profiles: String::new(),
        ..Settings::default()
    })));

    // Missing generate.ini -> -1.
    assert_eq!(simple_generator(state.clone()).await.unwrap(), -1);

    // Section without path is skipped gracefully -> 0.
    fs::write("generate.ini", "[nopath]\ntarget=ss\n").unwrap();
    assert_eq!(simple_generator(state.clone()).await.unwrap(), 0);

    // Requested artifact missing -> -3.
    fs::write("generate.ini", "[other]\npath=out.txt\n").unwrap();
    Arc::make_mut(&mut state.write().await.settings).generate_profiles = "missing".to_string();
    assert_eq!(simple_generator(state.clone()).await.unwrap(), -3);

    // Empty direct fetch in single-artifact mode -> -1 and must NOT emit bare BOM file.
    fs::write(
        "generate.ini",
        "[empty_direct]\npath=bad.txt\ndirect=true\nurl=ftp://invalid.local/nope\n",
    )
    .unwrap();
    Arc::make_mut(&mut state.write().await.settings).generate_profiles = "empty_direct".to_string();
    assert_eq!(simple_generator(state.clone()).await.unwrap(), -1);
    assert!(!tmp.path().join("bad.txt").exists());

    // Valid inline ss:// node conversion -> 0 and writes output file.
    fs::write(
        "generate.ini",
        "[ok_ss]\npath=ok_ss.txt\ntarget=ss\nlist=true\nurl=ss://YWVzLTI1Ni1nY206cHcxMjM@1.2.3.4:8388#TestNode\n",
    )
    .unwrap();
    Arc::make_mut(&mut state.write().await.settings).generate_profiles = "ok_ss".to_string();
    assert_eq!(simple_generator(state.clone()).await.unwrap(), 0);
    let out = fs::read_to_string(tmp.path().join("ok_ss.txt")).unwrap();
    assert!(out.contains("ss://"), "unexpected output: {out}");

    // Restore original cwd before tempdir drop.
    std::env::set_current_dir(orig_dir).unwrap();
}
