//! Trees written as deltas, and the reads that go through them.

mod common;

use bedstone_verifier::Code;
use bedstone_verifier::manifest::Manifest;
use common::*;
use serde_json::{Value, json};

fn repo(founder: &Key) -> Repo {
    let rules = policy(&[founder.entry(&["promoter", "steward"])], json!({}));
    Repo::new(rules, &[("a", "1"), ("b/c", "2")], &[founder])
}

/// A body whose tree is `files`, written as `delta`.
fn delta_body(files: &[(&str, &str)], delta: Value) -> Value {
    merge(tree_body(files), json!({"tree": null, "treeDelta": delta}))
}

fn commit_on(parent: &str, body: Value) -> Value {
    merge(
        body,
        json!({"ref": "main", "parents": [parent], "message": "delta"}),
    )
}

#[test]
fn a_chain_of_deltas_reads_like_full_trees() {
    let founder = Key::ed("founder", 1);
    let steps: [(&[(&str, &str)], Value); 3] = [
        (
            &[("a", "3"), ("b/c", "2")],
            json!({"set": tree(&[("a", "3")])}),
        ),
        (&[("b/c", "2")], json!({"remove": ["a"]})),
        (
            &[("b", "4"), ("d", "5")],
            json!({"set": tree(&[("b", "4"), ("d", "5")]), "remove": ["b/c"]}),
        ),
    ];
    let views = [false, true].map(|as_delta| {
        let mut repo = repo(&founder);
        for (files, delta) in &steps {
            repo.hold(files.iter().map(|(_, text)| *text));
            let body = if as_delta {
                delta_body(files, delta.clone())
            } else {
                tree_body(files)
            };
            let head = repo.head("main");
            repo.add("commit", commit_on(&head, body), &[&founder]);
        }
        let (root, head) = (repo.root(), repo.head("main"));
        let full = repo.state.resolve_tree(&head).unwrap().clone();
        let sides = json!({"from": root, "to": head});
        let mut diff = repo.ask("diff", sides.clone());
        let mut changes = repo.ask("changes", sides);
        for view in [&mut diff, &mut changes] {
            view["from"].take();
            view["to"].take();
        }
        assert_eq!(changes["evidenceGaps"], json!([]));
        let blame = repo.ask(
            "blame",
            json!({"subject": {"ref": "main"}, "pathOrRange": ""}),
        );
        let origins: Vec<_> = blame["lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|line| (line["path"].clone(), line["origin"]["seq"].clone()))
            .collect();
        (full, diff, changes, origins)
    });
    assert_eq!(views[0], views[1]);
}

#[test]
fn a_delta_has_one_form() {
    let founder = Key::ed("founder", 1);
    let mut repo = repo(&founder);
    let root = repo.root();
    let files = [("a", "3"), ("b/c", "2")];
    let set = tree(&[("a", "3")]);
    let forms = [
        json!({}),
        json!({"set": {}}),
        json!({"remove": []}),
        json!({"set": set, "remove": []}),
        json!({"set": {}, "remove": ["a"]}),
        json!({"set": set, "remove": ["a"]}),
        json!({"remove": ["b/c", "a"]}),
        json!({"remove": ["a", "a"]}),
        json!({"remove": ["/a"]}),
        json!({"set": tree(&[("x", "1"), ("x/y", "1")])}),
        json!({"set": set, "add": {}}),
    ];
    for delta in forms {
        let body = commit_on(&root, delta_body(&files, delta.clone()));
        let body = sign(repo.body("commit", body), &[&founder]);
        assert_eq!(
            Manifest::parse(body).unwrap_err().code,
            Code::InvalidManifest,
            "{delta}"
        );
    }
    for body in [
        merge(tree_body(&files), json!({"treeDelta": {"set": set}})),
        merge(tree_body(&files), json!({"tree": null})),
    ] {
        let body = sign(repo.body("commit", commit_on(&root, body)), &[&founder]);
        assert_eq!(
            Manifest::parse(body).unwrap_err().code,
            Code::InvalidManifest
        );
    }
}

#[test]
fn a_delta_is_checked_against_its_base() {
    let founder = Key::ed("founder", 1);
    let mut repo = repo(&founder);
    let root = repo.root();
    let mut refuse = |files: &[(&str, &str)], delta: Value, name: &str| {
        let body = merge(
            commit_on(&root, delta_body(files, delta)),
            json!({"ref": name}),
        );
        repo.try_add("commit", body, &[&founder])
    };
    let set = json!({"set": tree(&[("a", "3")])});
    let right = [("a", "3"), ("b/c", "2")];
    assert_eq!(refuse(&right, set.clone(), "new"), Code::BindingMismatch);
    assert_eq!(
        refuse(&right, json!({"remove": ["z"]}), "main"),
        Code::BindingMismatch
    );
    // Each of these breaks only the reconstructed tree.
    let nested = json!({"set": tree(&[("b", "9")])});
    assert_eq!(refuse(&right, nested, "main"), Code::BindingMismatch);
    assert_eq!(refuse(&[("a", "3")], set, "main"), Code::DigestMismatch);
    // Path metadata counts bytes, and the limit applies to deltas alone.
    let long = "é".repeat(1_048_576);
    let huge = json!({"set": tree(&[(&long, "1")])});
    let whole = [("a", "1"), ("b/c", "2"), (&long, "1")];
    assert_eq!(refuse(&whole, huge, "main"), Code::BindingMismatch);
    let full = commit_on(&root, tree_body(&whole));
    repo.add("commit", full, &[&founder]);
}
