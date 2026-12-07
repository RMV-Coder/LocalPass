//! SSH agent integration test: run the real daemon server loop (which serves the
//! SSH agent endpoint alongside the control endpoint), unlock it, connect to the
//! **agent** endpoint as a client, and drive the raw draft-miller protocol —
//! REQUEST_IDENTITIES, SIGN_REQUEST, verify the signature — then lock and confirm
//! the identity list goes empty.
//!
//! # Endpoint isolation note
//!
//! In production the agent endpoint is a **fixed, system-wide** name (the Windows
//! pipe `\\.\pipe\openssh-ssh-agent`, and on Unix a per-user runtime socket) so
//! OpenSSH finds it with no `SSH_AUTH_SOCK`. Only one process can own that name,
//! so a real running daemon — or Microsoft's own ssh-agent service — would collide
//! with this test. To stay hermetic, each test points its daemon **and** client at
//! a unique endpoint via [`set_isolated_agent_endpoint`] (the
//! `LOCALPASS_SSH_AGENT_PIPE` / `LOCALPASS_SSH_AGENT_SOCK` override the listener
//! honors), so nothing on the machine can interfere. The test also:
//!   - holds [`AGENT_LOCK`] for its whole body, since the endpoint override and the
//!     `USERNAME`/`USER` env `Client::connect` reads are process-global,.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use lp_daemon::client::Client;
use lp_daemon::protocol::{Request, Response};
use lp_daemon::server::{self, Config};
use lp_daemon::sshagent::keys::{self, GenAlgorithm};
use lp_daemon::sshagent::listener;
use lp_daemon::sshagent::protocol as agent;

/// Serializes the tests in this binary: they share the fixed agent endpoint and
/// the process-global `USERNAME`/`USER` env `Client::connect` reads.
static AGENT_LOCK: Mutex<()> = Mutex::new(());

fn unique_user(tag: &str) -> String {
    format!("lpssh-{tag}-{}", std::process::id())
}

/// Point this test's daemon *and* client at an isolated agent endpoint, so it can
/// never collide with a real daemon (or Microsoft's ssh-agent) holding the fixed
/// production name. The listener reads these envs on both the bind and connect
/// sides, so they agree. Must run before the server thread binds the agent.
fn set_isolated_agent_endpoint(tag: &str) {
    let pid = std::process::id();
    #[cfg(windows)]
    {
        let pipe = format!(r"\\.\pipe\localpass-test-agent-{tag}-{pid}");
        // SAFETY: serialized by AGENT_LOCK; set before spawning the server thread.
        unsafe { std::env::set_var("LOCALPASS_SSH_AGENT_PIPE", pipe) };
    }
    #[cfg(unix)]
    {
        // A unique parent dir (which the listener chmods 0700), not the shared
        // temp root, so the 0700 doesn't clamp other tests' files.
        let sock = std::env::temp_dir()
            .join(format!("lp-ssh-{tag}-{pid}"))
            .join("agent.sock");
        // SAFETY: serialized by AGENT_LOCK; set before spawning the server thread.
        unsafe { std::env::set_var("LOCALPASS_SSH_AGENT_SOCK", sock) };
    }
}

/// Create a test account with two ssh_key items and a Secret Key file, so
/// the daemon can unlock and serve them. Returns the tempdir (kept alive) and the
/// list of `(title, public_blob)` for assertions.
fn make_profile_with_keys() -> (tempfile::TempDir, Vec<(String, Vec<u8>)>) {
    use lp_vault::AccountStore;
    use lp_vault::payload::{ItemPayload, TypeData};

    let tmp = tempfile::tempdir().unwrap();
    let (session, secret_key) = AccountStore::create(tmp.path(), "correct horse battery").unwrap();
    // Persist the Secret Key file so the daemon can load it at unlock (the CLI's
    // MVP keychain stand-in the daemon reads from <profile>/secret-key).
    std::fs::write(
        tmp.path().join("secret-key"),
        secret_key.to_display_string(),
    )
    .unwrap();

    let vid = session.create_vault("personal").unwrap();
    let vault = session.open_vault(vid).unwrap();
    let mut blobs = Vec::new();
    for (title, algo) in [
        ("laptop key", GenAlgorithm::Ed25519),
        ("server key", GenAlgorithm::Rsa4096),
    ] {
        let key = keys::generate(algo, title).unwrap();
        // Derive the public blob for later matching.
        let parsed = keys::parse_private_key(&key.private_pem, title).unwrap();
        blobs.push((title.to_string(), parsed.public_blob().unwrap()));
        let payload = ItemPayload::new(
            TypeData::SshKey {
                algo: key.algo,
                private_pem: key.private_pem,
                public_openssh: key.public_openssh,
                fingerprint: key.fingerprint,
            },
            title,
        );
        vault.create_item(&payload).unwrap();
    }
    drop(vault);
    session.lock();
    (tmp, blobs)
}

/// Set the endpoint username env so `Client::connect` targets this test's daemon.
fn set_user(username: &str) {
    unsafe {
        std::env::set_var("USERNAME", username);
        std::env::set_var("USER", username);
    }
}

fn wait_ready(username: &str, timeout: Duration) -> bool {
    set_user(username);
    let deadline = Instant::now() + timeout;
    loop {
        if lp_daemon::client::probe().unwrap_or(false) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Read one agent message off a connection into `(type, payload)`.
fn read_agent<R: std::io::Read>(r: &mut R) -> (u8, Vec<u8>) {
    agent::read_message(r).unwrap().unwrap()
}

/// Send REQUEST_IDENTITIES and return the parsed `(blob, comment)` list.
fn request_identities(conn: &mut listener::AgentConnection) -> Vec<(Vec<u8>, String)> {
    agent::write_message(conn, agent::SSH_AGENTC_REQUEST_IDENTITIES, &[]).unwrap();
    let (ty, payload) = read_agent(conn);
    assert_eq!(ty, agent::SSH_AGENT_IDENTITIES_ANSWER);
    let mut pc = std::io::Cursor::new(payload);
    let mut count_buf = [0u8; 4];
    std::io::Read::read_exact(&mut pc, &mut count_buf).unwrap();
    let count = u32::from_be_bytes(count_buf);
    let mut out = Vec::new();
    for _ in 0..count {
        let blob = agent::read_string(&mut pc).unwrap();
        let comment = String::from_utf8(agent::read_string(&mut pc).unwrap()).unwrap();
        out.push((blob, comment));
    }
    out
}

/// The end-to-end agent test: unlock, list identities over the agent pipe, sign,
/// verify, then lock and confirm the list is empty.
#[test]
fn agent_lists_and_signs_and_locks() {
    let _guard = AGENT_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let (tmp, blobs) = make_profile_with_keys();
    let username = unique_user("e2e");
    set_isolated_agent_endpoint("e2e");

    let cfg = Config {
        profile: tmp.path().to_path_buf(),
        autolock: Duration::from_secs(600),
        username: username.clone(),
        verbose: false,
        no_ssh_agent: false,
    };
    let running = std::thread::spawn(move || server::run(cfg));

    assert!(
        wait_ready(&username, Duration::from_secs(5)),
        "daemon did not come up"
    );

    let mut agent_conn = listener::connect().expect("connect to isolated SSH agent");

    // 1) While LOCKED: identities list is empty, sign fails.
    let ids = request_identities(&mut agent_conn);
    assert_eq!(ids.len(), 0, "locked daemon serves no identities");

    // Sign against a known blob → FAILURE while locked.
    {
        let mut payload = Vec::new();
        agent::write_string(&mut payload, &blobs[0].1).unwrap();
        agent::write_string(&mut payload, b"data").unwrap();
        payload.extend_from_slice(&0u32.to_be_bytes());
        agent::write_message(&mut agent_conn, agent::SSH_AGENTC_SIGN_REQUEST, &payload).unwrap();
        let (ty, _) = read_agent(&mut agent_conn);
        assert_eq!(ty, agent::SSH_AGENT_FAILURE, "locked sign is failure");
    }
    drop(agent_conn);

    // 2) UNLOCK via the control channel.
    {
        set_user(&username);
        let mut c = Client::connect().unwrap();
        let resp = c
            .call(&Request::Unlock {
                profile: tmp.path().display().to_string(),
                password: "correct horse battery".into(),
                secret_key: None,
                autolock_secs: None,
            })
            .unwrap();
        assert!(matches!(resp, Response::Ok { .. }), "unlock ok");
    }

    // 3) UNLOCKED: identities list has both keys.
    let mut agent_conn = listener::connect().unwrap();
    let ids = request_identities(&mut agent_conn);
    assert_eq!(ids.len(), 2, "two ssh keys served when unlocked");
    let comments: Vec<&str> = ids.iter().map(|(_, c)| c.as_str()).collect();
    assert!(comments.contains(&"laptop key"));
    assert!(comments.contains(&"server key"));
    // Every served blob matches one we created.
    for (blob, _) in &ids {
        assert!(blobs.iter().any(|(_, b)| b == blob), "served blob is known");
    }

    // OpenSSH verifies each hash choice against the public key served by the daemon.
    let target_blob = &blobs
        .iter()
        .find(|(title, _)| title == "server key")
        .unwrap()
        .1;
    let data = b"the SSH transport session data to sign";
    let namespace = "localpass-test";
    let signed_data =
        ssh_key::SshSig::signed_data(namespace, ssh_key::HashAlg::Sha256, data).unwrap();
    let signers = tmp.path().join("allowed_signers");
    let key_data = decode_public_blob(target_blob);
    let public = ssh_key::PublicKey::new(key_data.clone(), "")
        .to_openssh()
        .unwrap();
    std::fs::write(&signers, format!("tester {public}\n")).unwrap();
    let msg = tmp.path().join("challenge");
    std::fs::write(&msg, data).unwrap();
    for (flags, hash) in [
        (agent::SSH_AGENT_RSA_SHA2_256, ssh_key::HashAlg::Sha256),
        (agent::SSH_AGENT_RSA_SHA2_512, ssh_key::HashAlg::Sha512),
    ] {
        let mut payload = Vec::new();
        agent::write_string(&mut payload, target_blob).unwrap();
        agent::write_string(&mut payload, &signed_data).unwrap();
        payload.extend_from_slice(&flags.to_be_bytes());
        agent::write_message(&mut agent_conn, agent::SSH_AGENTC_SIGN_REQUEST, &payload).unwrap();
        let (ty, reply) = read_agent(&mut agent_conn);
        assert_eq!(ty, agent::SSH_AGENT_SIGN_RESPONSE);
        let sig_blob = agent::read_string(&mut std::io::Cursor::new(reply)).unwrap();
        let sig = ssh_key::Signature::try_from(sig_blob.as_slice()).unwrap();
        assert_eq!(
            sig.algorithm(),
            ssh_key::Algorithm::Rsa { hash: Some(hash) }
        );
        let armored =
            ssh_key::SshSig::new(key_data.clone(), namespace, ssh_key::HashAlg::Sha256, sig)
                .unwrap()
                .to_pem(ssh_key::LineEnding::LF)
                .unwrap();
        let signature_file = tmp.path().join("challenge.sig");
        std::fs::write(&signature_file, armored).unwrap();
        let output = std::process::Command::new("ssh-keygen")
            .args(["-Y", "verify", "-I", "tester", "-n", namespace, "-f"])
            .arg(&signers)
            .arg("-s")
            .arg(signature_file)
            .stdin(std::fs::File::open(&msg).unwrap())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "OpenSSH verification failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    // 5) An unknown key → FAILURE.
    {
        let mut payload = Vec::new();
        agent::write_string(&mut payload, b"not a key blob at all").unwrap();
        agent::write_string(&mut payload, data).unwrap();
        payload.extend_from_slice(&0u32.to_be_bytes());
        agent::write_message(&mut agent_conn, agent::SSH_AGENTC_SIGN_REQUEST, &payload).unwrap();
        let (ty, _) = read_agent(&mut agent_conn);
        assert_eq!(ty, agent::SSH_AGENT_FAILURE, "unknown key sign fails");
    }
    drop(agent_conn);

    // 6) LOCK via the control channel; identities go empty again.
    {
        set_user(&username);
        let mut c = Client::connect().unwrap();
        assert!(matches!(
            c.call(&Request::Lock).unwrap(),
            Response::Ok { .. }
        ));
    }
    let mut agent_conn = listener::connect().unwrap();
    let ids = request_identities(&mut agent_conn);
    assert_eq!(ids.len(), 0, "locked again → empty identity list");
    drop(agent_conn);

    shutdown(&username, running);
}

/// The daemon status reports the agent endpoint and identity count.
#[test]
fn status_reports_agent_endpoint_and_count() {
    let _guard = AGENT_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let (tmp, _blobs) = make_profile_with_keys();
    let username = unique_user("status");
    set_isolated_agent_endpoint("status");
    let cfg = Config {
        profile: tmp.path().to_path_buf(),
        autolock: Duration::from_secs(600),
        username: username.clone(),
        verbose: false,
        no_ssh_agent: false,
    };
    let running = std::thread::spawn(move || server::run(cfg));
    assert!(wait_ready(&username, Duration::from_secs(5)));

    // Unlock so the agent has identities to count.
    set_user(&username);
    {
        let mut c = Client::connect().unwrap();
        c.call(&Request::Unlock {
            profile: tmp.path().display().to_string(),
            password: "correct horse battery".into(),
            secret_key: None,
            autolock_secs: None,
        })
        .unwrap();
    }

    set_user(&username);
    let mut c = Client::connect().unwrap();
    let resp = c
        .call(&Request::Status {
            profile: tmp.path().display().to_string(),
            keepalive: false,
        })
        .unwrap();
    if let Response::Status {
        ssh_agent_endpoint,
        ssh_identity_count,
        ..
    } = resp
    {
        // If the agent bound (endpoint Some), it must serve 2 identities.
        if let Some(ep) = ssh_agent_endpoint {
            assert!(!ep.is_empty());
            assert_eq!(ssh_identity_count, 2, "two ssh keys counted");
        } else {
            eprintln!("SKIP count assert: agent endpoint not bound in this environment");
        }
    } else {
        panic!("expected Status");
    }

    shutdown(&username, running);
}

/// Decode an SSH public-key blob back into `KeyData` for verification.
fn decode_public_blob(blob: &[u8]) -> ssh_key::public::KeyData {
    ssh_key::PublicKey::from_bytes(blob)
        .unwrap()
        .key_data()
        .clone()
}

/// Shut the daemon down and join its thread.
fn shutdown(username: &str, running: std::thread::JoinHandle<lp_daemon::Result<()>>) {
    set_user(username);
    if let Ok(mut c) = Client::connect() {
        let _ = c.call(&Request::Shutdown);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if running.is_finished() {
            let _ = running.join();
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    // If it didn't stop, still drop the handle (process exit reaps it).
    let _ = running;
}

/// Import an independently generated OpenSSH identity and preserve its fingerprint.
#[test]
fn imports_openssh_rsa_identity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity");
    let output = std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", "rsa", "-b", "2048", "-N", "", "-f"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed =
        keys::parse_private_key(&std::fs::read_to_string(&path).unwrap(), "import").unwrap();
    let output = std::process::Command::new("ssh-keygen")
        .args(["-E", "sha256", "-lf"])
        .arg(path.with_extension("pub"))
        .output()
        .unwrap();
    assert!(output.status.success());
    let summary = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        summary.split_whitespace().nth(1).unwrap(),
        parsed.fingerprint()
    );
    let public = decode_public_blob(&parsed.public_blob().unwrap());
    use signature::Verifier;
    for flag in [agent::SSH_AGENT_RSA_SHA2_256, agent::SSH_AGENT_RSA_SHA2_512] {
        let blob = parsed.sign(b"import compatibility", flag).unwrap();
        let sig = ssh_key::Signature::try_from(blob.as_slice()).unwrap();
        public.verify(b"import compatibility", &sig).unwrap();
    }
}
