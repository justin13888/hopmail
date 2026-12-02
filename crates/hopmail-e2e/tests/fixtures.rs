//! Every committed fixture set opens with the current code, and a fresh one round-trips.

use hopmail_e2e::fixtures::{generate, verify};

#[tokio::test]
async fn a_fresh_set_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    let set = dir.path().join("set");
    let expect = generate(&set, 7).await.unwrap();
    assert_eq!(expect.aliases.len(), 5);
    assert!(expect.history >= 4, "{expect:?}");
    verify(&set).unwrap();
    assert!(generate(&set, 7).await.is_err(), "never overwrites");
}

#[tokio::test]
async fn every_committed_set_still_opens() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let Ok(sets) = std::fs::read_dir(&root) else {
        return; // None committed yet: the first set comes with 0.1.0.
    };
    for set in sets {
        let set = set.unwrap().path();
        if set.is_dir() {
            verify(&set).unwrap();
        }
    }
}
