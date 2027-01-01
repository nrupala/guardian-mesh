// Copyright (c) 2026 Nrupal Akolkar
// SPDX-License-Identifier: Apache-2.0
//! Brief 003 live bypass proof: drives the shipped `gm publish execute`
//! binary. No token, forged token and wrong-action token must all fail
//! closed (no output file written); a valid action-bound token executes.
use guardian_meshd::execution_token::issue_token;
use guardian_meshd::proto::ActionDescriptor;
use guardian_meshd::sealed_envelope::generate_keypair;
use ml_dsa::Keypair;
use sha2::Digest;
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;

fn run(dir: &PathBuf, token_file: &str, out: &str) -> (bool, bool) {
    let output = Command::new(env!("CARGO_BIN_EXE_gm"))
        .args(["publish", "execute", "--receipt-file", dir.join("receipt.json").to_str().unwrap(),
               "--token-file", dir.join(token_file).to_str().unwrap(),
               "--verifying-key-file", dir.join("vk.hex").to_str().unwrap(),
               "--content-file", dir.join("content.txt").to_str().unwrap(),
               "--out", dir.join(out).to_str().unwrap()])
        .output().unwrap();
    (output.status.success(), dir.join(out).exists())
}

#[test]
fn brief003_live_bypass_attempts_fail_and_valid_token_executes() {
    let dir = std::env::temp_dir().join(format!("gm-brief003-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let content = b"brief003 publish payload";
    std::fs::write(dir.join("content.txt"), content).unwrap();
    let sha = hex::encode(sha2::Sha256::digest(content));
    let mut metadata = HashMap::new();
    metadata.insert("channel".to_string(), "blog".to_string());
    metadata.insert("content_bytes".to_string(), content.len().to_string());
    metadata.insert("content_sha256".to_string(), sha.clone());
    metadata.insert("kind".to_string(), "publish".to_string());
    let action = ActionDescriptor { action_type: "PUBLISH".into(), context: "publishing:blog".into(), target: "dest".into(), metadata: metadata.clone() };
    let receipt = serde_json::json!({"verdict":"ALLOW","destination":"dest","channel":"blog","content_sha256":sha,"proof":{"action_id":"PUBLISH"}});
    std::fs::write(dir.join("receipt.json"), receipt.to_string()).unwrap();
    let (sk, vk) = generate_keypair();
    std::fs::write(dir.join("vk.hex"), hex::encode(vk.encode())).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    // no token
    std::fs::write(dir.join("empty.bin"), b"").unwrap();
    let (ok, written) = run(&dir, "empty.bin", "out-no.txt");
    assert!(!ok && !written, "no-token attempt must fail closed");
    // forged token
    std::fs::write(dir.join("forged.bin"), vec![7u8; 128]).unwrap();
    let (ok, written) = run(&dir, "forged.bin", "out-forged.txt");
    assert!(!ok && !written, "forged-token attempt must fail closed");
    // wrong-action token (same key, different target)
    let mut other = action.clone(); other.target = "elsewhere".into();
    let wrong = issue_token(&sk, &other, "s", "t", now);
    std::fs::write(dir.join("wrong.bin"), &wrong).unwrap();
    let (ok, written) = run(&dir, "wrong.bin", "out-wrong.txt");
    assert!(!ok && !written, "wrong-action token must fail closed");
    // valid token executes
    let token = issue_token(&sk, &action, "s", "t", now);
    std::fs::write(dir.join("token.bin"), &token).unwrap();
    let (ok, written) = run(&dir, "token.bin", "out-valid.txt");
    assert!(ok && written, "valid token must execute");
    assert_eq!(std::fs::read(dir.join("out-valid.txt")).unwrap(), content.to_vec());
}
