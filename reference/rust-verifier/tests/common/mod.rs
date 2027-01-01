//! Builds and signs v0.3 repositories. Every key comes from a fixed seed.
#![allow(dead_code)]

use std::sync::Arc;

use bedstone_verifier::bundle::{Bundle, ExportOptions, export};
use bedstone_verifier::crypto::{KeyType, ecdsa_p1363_to_der, encode_b64u};
use bedstone_verifier::jcs::{digest, sha256, sha256_hex};
use bedstone_verifier::manifest::signed_digest;
use bedstone_verifier::verify::{Blobs, Options, append};
use bedstone_verifier::{Code, Error, Manifest, State};
use ed25519_dalek::Signer as _;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as _};
use serde_json::{Value, json};

pub const T0: u64 = 1_798_761_600_000;
pub const LOG_ID: &str = "0123456789abcdef0123456789abcdef";
pub const RP_ID: &str = "example.com";
pub const ORIGIN: &str = "https://example.com";
pub const UP_UV: u8 = 0x05;
pub const BACKUP_ELIGIBLE: u8 = 0x08;

pub enum Secret {
    MlDsa65(Box<ml_dsa_65::PrivateKey>, Vec<u8>),
    P384(p384::ecdsa::SigningKey),
    P256(p256::ecdsa::SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
    /// The flags its assertions carry.
    Webauthn(p256::ecdsa::SigningKey, u8),
}

impl Secret {
    fn new(key_type: KeyType, seed: u8) -> Self {
        match key_type {
            KeyType::MlDsa65 => {
                let (public, private) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
                Self::MlDsa65(Box::new(private), public.into_bytes().to_vec())
            }
            KeyType::EcdsaP384 => {
                Self::P384(p384::ecdsa::SigningKey::from_slice(&[seed; 48]).unwrap())
            }
            KeyType::EcdsaP256 => {
                Self::P256(p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap())
            }
            KeyType::Ed25519 => Self::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[seed; 32])),
            KeyType::WebauthnEs256 => Self::Webauthn(
                p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap(),
                UP_UV,
            ),
        }
    }

    fn key_type(&self) -> KeyType {
        match self {
            Self::MlDsa65(..) => KeyType::MlDsa65,
            Self::P384(_) => KeyType::EcdsaP384,
            Self::P256(_) => KeyType::EcdsaP256,
            Self::Ed25519(_) => KeyType::Ed25519,
            Self::Webauthn(..) => KeyType::WebauthnEs256,
        }
    }

    fn public(&self) -> Vec<u8> {
        match self {
            Self::MlDsa65(_, public) => public.clone(),
            Self::P384(key) => key
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
            Self::P256(key) | Self::Webauthn(key, _) => key
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
            Self::Ed25519(key) => key.verifying_key().to_bytes().to_vec(),
        }
    }

    fn sign(&self, digest: &str) -> Value {
        let message = format!("bedstone:0.3:{digest}").into_bytes();
        let sig = match self {
            Self::MlDsa65(key, _) => key
                .try_sign_with_seed(&[7; 32], &message, &[])
                .unwrap()
                .to_vec(),
            Self::P384(key) => {
                let sig: p384::ecdsa::Signature = key.sign(&message);
                sig.to_bytes().to_vec()
            }
            Self::P256(key) => {
                let sig: p256::ecdsa::Signature = key.sign(&message);
                sig.to_bytes().to_vec()
            }
            Self::Ed25519(key) => key.sign(&message).to_bytes().to_vec(),
            Self::Webauthn(key, flags) => {
                let challenge = encode_b64u(&hex::decode(digest).unwrap());
                let client = json!({
                    "type": "webauthn.get", "challenge": challenge, "origin": ORIGIN,
                    "crossOrigin": false,
                });
                return assertion(key, *flags, client.to_string().as_bytes());
            }
        };
        json!({"type": self.key_type().name(), "sig": encode_b64u(&sig)})
    }
}

/// A `webauthn-es256` signature entry over the given client data.
pub fn assertion(key: &p256::ecdsa::SigningKey, flags: u8, client: &[u8]) -> Value {
    let auth = [&sha256(RP_ID.as_bytes())[..], &[flags, 0, 0, 0, 1]].concat();
    let sig: p256::ecdsa::Signature = key.sign(&[&auth[..], &sha256(client)].concat());
    json!({
        "type": "webauthn-es256",
        "sig": encode_b64u(&ecdsa_p1363_to_der(&sig.to_bytes()).unwrap()),
        "authenticatorData": encode_b64u(&auth),
        "clientDataJson": encode_b64u(client),
    })
}

pub struct Key {
    pub id: &'static str,
    pub primary: Secret,
    pub companion: Option<Secret>,
}

impl Key {
    /// A standalone key of a type, from a seed.
    pub fn new(id: &'static str, key_type: KeyType, seed: u8) -> Self {
        Self {
            id,
            primary: Secret::new(key_type, seed),
            companion: None,
        }
    }

    pub fn ed(id: &'static str, seed: u8) -> Self {
        Self::new(id, KeyType::Ed25519, seed)
    }

    pub fn hybrid(mut self, seed: u8) -> Self {
        self.companion = Some(Secret::new(KeyType::MlDsa65, seed));
        self
    }

    pub fn with_flags(mut self, flags: u8) -> Self {
        if let Secret::Webauthn(_, f) = &mut self.primary {
            *f = flags;
        }
        self
    }

    /// The members a delegate key has.
    pub fn material(&self) -> Value {
        let describe = |secret: &Secret| json!({"type": secret.key_type().name(), "publicKey": encode_b64u(&secret.public())});
        let mut out = describe(&self.primary);
        if let Some(companion) = &self.companion {
            out["companion"] = describe(companion);
        }
        out
    }

    pub fn entry(&self, roles: &[&str]) -> Value {
        merge(self.material(), json!({"id": self.id, "roles": roles}))
    }

    pub fn sign(&self, digest: &str) -> Value {
        let mut out = self.primary.sign(digest);
        if let Some(companion) = &self.companion {
            out["companion"] = companion.sign(digest);
        }
        out
    }
}

/// `base` with the members of `extra`. A `null` removes a member.
pub fn merge(mut base: Value, extra: Value) -> Value {
    for (name, value) in extra.as_object().unwrap() {
        if value.is_null() {
            base.as_object_mut().unwrap().remove(name);
        } else {
            base[name] = value.clone();
        }
    }
    base
}

/// Sets `signers` and signs as each of them.
pub fn sign(value: Value, signers: &[&Key]) -> Value {
    let named: Vec<Value> = signers.iter().map(|k| json!({"keyId": k.id})).collect();
    sign_as(merge(value, json!({"signers": named})), signers)
}

/// Signs as the delegate `key` acting through `delegation`.
pub fn sign_delegated(value: Value, key: &Key, delegation: &str) -> Value {
    let signers = json!([{"keyId": key.id, "delegation": delegation}]);
    sign_as(merge(value, json!({"signers": signers})), &[key])
}

/// Signs whatever `signers` the value already has.
pub fn sign_as(mut value: Value, keys: &[&Key]) -> Value {
    let digest = signed_digest(&value);
    value["signatures"] = keys.iter().map(|key| key.sign(&digest)).collect();
    value
}

pub fn blob(text: &str) -> Value {
    json!({"sha256": sha256_hex(text.as_bytes()), "size": text.len()})
}

/// A tree of `(path, contents)`.
pub fn tree(files: &[(&str, &str)]) -> Value {
    let entry = |text| merge(blob(text), json!({"mode": "100644"}));
    Value::Object(
        files
            .iter()
            .map(|(path, text)| (path.to_string(), entry(text)))
            .collect(),
    )
}

/// The `tree` and `treeDigest` members of a tree-mode body.
pub fn tree_body(files: &[(&str, &str)]) -> Value {
    let tree = tree(files);
    json!({"refMode": "tree", "treeDigest": digest(&tree), "tree": tree})
}

/// The `entries` and `entriesDigest` members of a log-mode body.
pub fn log_body(contents: &[&str]) -> Value {
    let entries: Value = contents.iter().map(|text| blob(text)).collect();
    json!({"refMode": "log", "entriesDigest": digest(&entries), "entries": entries})
}

pub fn policy(keys: &[Value], extra: Value) -> Value {
    let keys = keys
        .iter()
        .map(|k| (k["id"].as_str().unwrap().to_owned(), k.clone()));
    let keys = Value::Object(keys.collect());
    merge(json!({"keys": keys, "promotionQuorum": {"k": 1}}), extra)
}

pub type Outcome<T> = Result<T, Error>;

/// A growing repository. Each artifact is signed one second after the one before.
#[derive(Clone)]
pub struct Repo {
    pub state: State,
    pub clock: u64,
    pub blobs: Blobs,
}

impl Repo {
    pub fn inception(policy: Value, files: &[(&str, &str)], signers: &[&Key]) -> Value {
        let tree = tree(files);
        let body = json!({
            "version": "0.3", "kind": "inception", "signedAt": T0, "rpId": RP_ID,
            "allowedOrigins": [ORIGIN], "policy": policy, "treeDigest": digest(&tree), "tree": tree,
        });
        sign(body, signers)
    }

    pub fn new(policy: Value, files: &[(&str, &str)], signers: &[&Key]) -> Self {
        let mut repo = Self {
            state: State::default(),
            clock: T0,
            blobs: Blobs::new(),
        };
        repo.hold(files.iter().map(|(_, text)| *text));
        repo.push(Self::inception(policy, files, signers));
        repo
    }

    pub fn hold<'t>(&mut self, contents: impl IntoIterator<Item = &'t str>) {
        for text in contents {
            let bytes = text.as_bytes().to_vec();
            self.blobs.insert(sha256_hex(&bytes), bytes);
        }
    }

    pub fn id(&self) -> String {
        self.state.repo_id().to_owned()
    }

    pub fn root(&self) -> String {
        self.state.entries()[0].digest().to_owned()
    }

    pub fn head(&self, name: &str) -> String {
        self.state.head(name).unwrap().to_owned()
    }

    /// An unsigned artifact on the current policy, one second later than the last.
    pub fn body(&mut self, kind: &str, members: Value) -> Value {
        self.clock += 1_000;
        let common = json!({
            "version": "0.3", "kind": kind, "signedAt": self.clock, "repoId": self.state.repo_id(),
            "policyRef": self.state.active_policy_digest(),
        });
        merge(common, members)
    }

    pub fn offer(&self, value: &Value, now: Option<u64>) -> Outcome<State> {
        let manifest = Arc::new(Manifest::parse(value.clone())?);
        append(&self.state, manifest, now, Options::default())
    }

    pub fn push(&mut self, value: Value) -> String {
        self.state = self
            .offer(&value, None)
            .unwrap_or_else(|e| panic!("{e} in {}", value["kind"]));
        signed_digest(&value)
    }

    /// The code `value` is refused with offline.
    pub fn refuse(&self, value: &Value) -> Code {
        match self.offer(value, None) {
            Ok(_) => panic!("{} was accepted", value["kind"]),
            Err(error) => error.code,
        }
    }

    pub fn add(&mut self, kind: &str, members: Value, signers: &[&Key]) -> String {
        let body = self.body(kind, members);
        self.push(sign(body, signers))
    }

    pub fn try_add(&mut self, kind: &str, members: Value, signers: &[&Key]) -> Code {
        let body = self.body(kind, members);
        self.refuse(&sign(body, signers))
    }

    pub fn commit(&mut self, name: &str, files: &[(&str, &str)], signer: &Key) -> String {
        self.hold(files.iter().map(|(_, text)| *text));
        let parent = self.state.head(name).unwrap_or(&self.root()).to_owned();
        let members = json!({"ref": name, "parents": [parent], "message": "commit"});
        self.add("commit", merge(tree_body(files), members), &[signer])
    }

    /// An unsigned tree-mode stage on the head of `main`.
    pub fn stage_body(&mut self, files: &[(&str, &str)], extra: Value) -> Value {
        self.hold(files.iter().map(|(_, text)| *text));
        let members = json!({
            "targetRef": "main", "baseCommit": self.head("main"), "summary": "stage",
        });
        self.body("stage", merge(merge(tree_body(files), members), extra))
    }

    pub fn stage(&mut self, files: &[(&str, &str)], signer: &Key) -> String {
        let body = self.stage_body(files, json!({}));
        self.push(sign(body, &[signer]))
    }

    pub fn decide(
        &mut self,
        target: &str,
        decision: &str,
        scope: Option<&str>,
        key: &Key,
    ) -> String {
        let members = json!({"targetDigest": target, "decision": decision});
        let scope = scope.map_or(json!({}), |scope| json!({"scope": scope}));
        self.add("approval", merge(members, scope), &[key])
    }

    /// An unsigned fast-forward of `main` to `stage`.
    pub fn promote_body(&mut self, stage: &str, approvals: &[&str]) -> Value {
        let tree = self.state.get(stage).unwrap().manifest.raw["treeDigest"].clone();
        let members = json!({
            "ref": "main", "refMode": "tree", "parents": [self.head("main")],
            "sourceStages": [stage], "treeDigest": tree,
        });
        let cited = if approvals.is_empty() {
            json!({})
        } else {
            json!({"approvalDigests": approvals})
        };
        self.body("promote", merge(members, cited))
    }

    pub fn promote(&mut self, stage: &str, approvals: &[&str], signers: &[&Key]) -> String {
        let body = self.promote_body(stage, approvals);
        self.push(sign(body, signers))
    }

    pub fn try_promote(&mut self, stage: &str, approvals: &[&str], signers: &[&Key]) -> Error {
        let body = self.promote_body(stage, approvals);
        self.offer(&sign(body, signers), None)
            .expect_err("the promotion was accepted")
    }

    pub fn set_policy(&mut self, policy: Value, signers: &[&Key]) -> String {
        self.add("policy", json!({"policy": policy}), signers)
    }

    pub fn record(&mut self, topic: &str, extra: Value, signer: &Key) -> String {
        let members = json!({"topic": topic, "targetDigests": [], "payload": {}});
        self.add("record", merge(members, extra), &[signer])
    }

    /// An unsigned delegation from `issuer` to `delegate`, good for a day.
    pub fn delegation_body(&mut self, issuer: &Key, delegate: &Key, extra: Value) -> Value {
        let members = json!({
            "issuerKeyId": issuer.id, "delegateKeyId": delegate.id,
            "delegateKey": delegate.material(), "allowedKinds": ["stage", "record"],
            "notBefore": T0, "expiresAt": T0 + 86_400_000,
        });
        self.body("delegation", merge(members, extra))
    }

    pub fn delegate(&mut self, issuer: &Key, delegate: &Key, extra: Value) -> String {
        let body = self.delegation_body(issuer, delegate, extra);
        self.push(sign(body, &[issuer]))
    }

    /// A checkpoint of the current state, linked to `prev`.
    pub fn checkpoint(&self, prev: Option<&Value>, signers: &[&Key]) -> Value {
        let state = &self.state;
        let heads = state.refs().iter();
        let heads = heads.filter_map(|(name, r)| Some((name.clone(), json!(r.head.as_ref()?))));
        let version = prev.map_or(1, |p| p["checkpointVersion"].as_u64().unwrap() + 1);
        let mut out = json!({
            "version": "0.3", "type": "checkpoint", "repoId": state.repo_id(),
            "checkpointVersion": version, "signedAt": self.clock,
            "policyRef": state.active_policy_digest(), "refs": Value::Object(heads.collect()),
            "fingerprint": state.fingerprint().members(),
        });
        if let Some(prev) = prev {
            out["prevCheckpointDigest"] = signed_digest(prev).into();
        }
        sign(out, signers)
    }

    pub fn export(&self, since: Option<u64>, checkpoints: &[(u64, Value)]) -> String {
        let options = ExportOptions {
            log_id: LOG_ID,
            to_seq: None,
            since_seq: since,
            blobs: Some(&self.blobs),
            checkpoints,
        };
        export(&self.state, options).unwrap()
    }

    pub fn bundle(&self) -> Bundle {
        Bundle::decode(self.export(None, &[]).as_bytes()).unwrap()
    }

    /// Evaluates one conformance-style request against this repository.
    pub fn ask(&self, category: &str, input: Value) -> Value {
        ask(&self.export(None, &[]), category, input)
    }
}

pub fn ask(bundle: &str, category: &str, input: Value) -> Value {
    let request = json!({"category": category, "bundle": bundle, "input": input});
    bedstone_verifier::vector::evaluate(std::path::Path::new("."), &request).unwrap()
}

pub fn refusal(code: &str) -> Value {
    json!({"ok": false, "errorCode": code})
}
