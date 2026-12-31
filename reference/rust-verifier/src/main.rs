//! `bedstone-verifier <request.json>`: evaluates one conformance-style request.

use std::path::Path;
use std::process::ExitCode;

use bedstone_verifier::vector::evaluate;
use serde_json::Value;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(manifest), id) = (args.next(), args.next()) else {
        eprintln!("usage: bedstone-verifier <vectors.json> [vector-id]");
        return ExitCode::from(2);
    };
    let suite: Value = match std::fs::read(&manifest).map(|bytes| serde_json::from_slice(&bytes)) {
        Ok(Ok(suite)) => suite,
        Ok(Err(e)) => {
            eprintln!("{manifest}: {e}");
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("{manifest}: {e}");
            return ExitCode::from(2);
        }
    };
    let root = Path::new(&manifest).parent().unwrap_or(Path::new("."));
    for vector in suite["vectors"].as_array().into_iter().flatten() {
        if id.as_ref().is_some_and(|id| vector["id"] != id.as_str()) {
            continue;
        }
        println!(
            "{}",
            serde_json::json!({"id": vector["id"], "actual": evaluate(root, vector)})
        );
    }
    ExitCode::SUCCESS
}
