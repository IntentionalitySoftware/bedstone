//! Command-line access to the verifier. Every result is one line of canonical JSON.

use std::io::{BufRead, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use bedstone_verifier::jcs::canonicalize;
use bedstone_verifier::json::parse_strict;
use bedstone_verifier::vector::evaluate;
use serde_json::{Value, json};

const USAGE: &str = "\
usage: bedstone-verifier vectors <vectors.json> [vector-id]
       bedstone-verifier eval <category> [--bundle <file>] [--base <file>] [--input <json|@file|->]
       bedstone-verifier serve [fixture-root]

vectors  prints {\"id\",\"actual\"} for every vector of a suite, or for one
eval     prints the result of one request: {\"ok\":true,...} or {\"ok\":false,\"errorCode\",...}
serve    reads one request {\"id\"?,\"category\",\"bundle\"|\"fixture\"?,\"input\"} per line on stdin and
         prints {\"id\"?,\"actual\"} or {\"id\"?,\"harnessError\"} for each

exit status: 0 when every request was evaluated, whatever its result; 2 otherwise";

/// Requests wrap artifacts, so they nest deeper than any artifact may.
const MAX_REQUEST_DEPTH: usize = 512;

type Outcome = Result<(), String>;

fn parse(text: &str) -> Result<Value, String> {
    parse_strict(text, MAX_REQUEST_DEPTH).map_err(|e| e.message)
}

fn read_text(path: &str) -> Result<String, String> {
    if path == "-" {
        let mut text = String::new();
        let read = std::io::stdin().read_to_string(&mut text);
        return read.map(|_| text).map_err(|e| format!("stdin: {e}"));
    }
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

fn print(value: &Value) -> Outcome {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", canonicalize(value))
        .and_then(|()| out.flush())
        .map_err(|e| format!("stdout: {e}"))
}

fn vectors(path: &str, id: Option<&String>) -> Outcome {
    let suite = parse(&read_text(path)?)?;
    let root = Path::new(path).parent().unwrap_or(Path::new("."));
    let mut found = false;
    for vector in suite["vectors"].as_array().into_iter().flatten() {
        if id.is_some_and(|id| vector["id"] != id.as_str()) {
            continue;
        }
        found = true;
        let actual = evaluate(root, vector).map_err(|e| format!("{}: {}", vector["id"], e.0))?;
        print(&json!({"id": vector["id"], "actual": actual}))?;
    }
    if found || id.is_none() {
        Ok(())
    } else {
        Err("no vector has that id".into())
    }
}

fn eval(category: &str, options: &[String]) -> Outcome {
    let mut request = json!({"category": category, "input": {}});
    let mut base = None;
    for option in options.chunks(2) {
        let [name, value] = option else {
            return Err(USAGE.into());
        };
        // Paths are resolved against the working directory, and bytes are read by the evaluator,
        // so a bundle that is not UTF-8 reaches the decoder unchanged.
        match name.as_str() {
            "--bundle" => request["fixture"] = value.as_str().into(),
            "--base" => base = Some(value.as_str()),
            "--input" => {
                let text = match value.strip_prefix('@') {
                    Some(path) => read_text(path)?,
                    None if value == "-" => read_text("-")?,
                    None => value.clone(),
                };
                request["input"] = parse(&text)?;
            }
            _ => return Err(USAGE.into()),
        }
    }
    if let (Some(base), Value::Object(input)) = (base, &mut request["input"]) {
        input.insert("baseFixture".into(), base.into());
    }
    print(&evaluate(Path::new(""), &request).map_err(|e| e.0)?)
}

fn serve(root: &str) -> Outcome {
    let mut failed = false;
    for line in std::io::stdin().lock().lines() {
        let line = line.map_err(|e| format!("stdin: {e}"))?;
        let mut response = json!({});
        let request = parse(&line);
        if let Some(id) = request.as_ref().ok().and_then(|r| r.get("id")) {
            response["id"] = id.clone();
        }
        let result = request.and_then(|r| evaluate(Path::new(root), &r).map_err(|e| e.0));
        match result {
            Ok(actual) => response["actual"] = actual,
            Err(message) => {
                failed = true;
                response["harnessError"] = message.into();
            }
        }
        print(&response)?;
    }
    if failed {
        Err("some requests could not be evaluated".into())
    } else {
        Ok(())
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let outcome = match words.as_slice() {
        ["vectors", path] => vectors(path, None),
        ["vectors", path, _] => vectors(path, args.get(2)),
        ["eval", category, ..] => eval(category, &args[2..]),
        ["serve"] => serve("."),
        ["serve", root] => serve(root),
        _ => Err(USAGE.into()),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}
