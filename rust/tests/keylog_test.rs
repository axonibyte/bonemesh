// BONEMESH_KEYLOG emitter over real loopback nodes (security.md §8). Its own
// test binary so the process-wide env var cannot bleed into other tests. Both
// ends write their directional transport keys; because the role→direction
// mapping is correct, the two ends agree on the I2R key, the R2I key, and the
// transcript-hash label — proof the emitted keys are the real shared session
// keys.
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bonemesh::node::{Config, Node};
use bonemesh::{cert, crypto};

const MESH: &str = "acme-prod";
// These suites start real nodes, so certificate validity is judged against the
// wall clock rather than an instant the test supplies. A hardcoded absolute NOW
// therefore expires: the previous value (1_788_600_000, with a +100_000s window)
// stopped being valid on 2026-09-07 and silently took every live-node test in
// this file with it. Derive it instead, as the Java, Go, JS and Elixir suites do.
// cert_test.rs keeps a fixed NOW on purpose -- it passes `now` to verify()
// explicitly, so it is deterministic and cannot rot.
fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn config(root_priv: &[u8; 32], root_pub: &[u8], label: &str) -> Config {
    let (pub_key, priv_seed) = crypto::mldsa65_generate();
    let c = cert::sign(cert::build(MESH, label, &pub_key, now() - 100, now() + 100_000), root_priv);
    Config {
        label: label.to_string(),
        mesh: MESH.to_string(),
        root_public: root_pub.to_vec(),
        cert: c,
        id_private: priv_seed,
        listen_host: None,
    }
}

// dir -> set of (th, key) seen at epoch 0. Only a finished line counts: the file
// is read while the nodes may still be writing it, and an unterminated last line
// may be a record still on its way.
fn parse(path: &str) -> std::collections::HashMap<String, Vec<(String, String)>> {
    let mut out: std::collections::HashMap<String, Vec<(String, String)>> = Default::default();
    let raw = std::fs::read_to_string(path).unwrap_or_default();
    for ln in raw.split_inclusive('\n').filter_map(|l| l.strip_suffix('\n')) {
        let f: Vec<&str> = ln.split_whitespace().collect();
        if f.len() != 3 || !f[0].ends_with("_TRAFFIC_0") {
            continue;
        }
        let dir = f[0].trim_start_matches("BMX3_").trim_end_matches("_TRAFFIC_0").to_string();
        out.entry(dir).or_default().push((f[1].to_string(), f[2].to_string()));
    }
    out
}

#[test]
fn keylog_emits_agreeing_directional_keys() {
    let path = std::env::temp_dir()
        .join("bonemesh_keylog_test.klog")
        .to_string_lossy()
        .to_string();
    let _ = std::fs::remove_file(&path);
    std::env::set_var("BONEMESH_KEYLOG", &path);

    let (root_pub, root_priv) = crypto::mldsa87_generate();
    let alpha = Node::start(config(&root_priv, &root_pub, "alpha"), 0).unwrap();
    let beta = Node::start(config(&root_priv, &root_pub, "beta"), 0).unwrap();
    alpha.connect("127.0.0.1", beta.port()).unwrap();

    // Wait for exactly what is asserted below: two well-formed epoch-0 entries in
    // each direction. This used to wait for four lines, under a 5 s cap, and then
    // assert regardless (#25). Four lines is not that: a record caught half
    // written ends in a partial line that counts but does not parse, and under
    // load the responder, which verifies the initiator's last message after
    // `connect` has already returned, could miss the cap -- both then failed as
    // "both ends should have written it" rather than as what they were. The
    // deadline only bounds a broken node: the loop leaves as soon as the entries
    // are there, and a miss now says that it timed out and what it saw.
    let complete = |m: &std::collections::HashMap<String, Vec<(String, String)>>| {
        ["I2R", "R2I"].iter().all(|d| m.get(*d).is_some_and(|e| e.len() >= 2))
    };
    let wait = Duration::from_secs(30);
    let deadline = Instant::now() + wait;
    let mut by_dir = parse(&path);
    while !complete(&by_dir) {
        assert!(
            Instant::now() < deadline,
            "timed out after {wait:?} waiting for both ends' epoch-0 entries; the file holds:\n{}",
            std::fs::read_to_string(&path).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(50));
        by_dir = parse(&path);
    }

    for dir in ["I2R", "R2I"] {
        let entries = by_dir.get(dir).unwrap_or_else(|| panic!("no {dir} entries"));
        assert!(entries.len() >= 2, "{dir}: both ends should have written it, got {}", entries.len());
        let key0 = &entries[0].1;
        assert_eq!(key0.len(), 64, "{dir} key is not a 32-byte hex value: {key0}");
        for e in entries {
            assert_eq!(&e.1, key0, "{dir} key disagrees between ends (role→direction mapping wrong)");
            assert_eq!(e.0, entries[0].0, "{dir} transcript-hash disagrees between ends");
        }
    }
    assert_ne!(by_dir["I2R"][0].1, by_dir["R2I"][0].1, "I2R and R2I keys are identical");

    std::env::remove_var("BONEMESH_KEYLOG");
    let _ = std::fs::remove_file(&path);
    alpha.kill();
    beta.kill();
}
