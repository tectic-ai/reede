//! The Python agents in `examples/agents`, run against the real `reede` binary.
//! What each run must show is in `examples/agents/agents_check.py`.

use std::process::Command;

#[test]
fn example_agents_run_as_documented() {
    let status = Command::new("python3")
        .arg("agents_check.py")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/agents"))
        .env("REEDE_BIN", env!("CARGO_BIN_EXE_reede"))
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .status()
        .expect("python3 is needed for this test");
    assert!(status.success());
}
