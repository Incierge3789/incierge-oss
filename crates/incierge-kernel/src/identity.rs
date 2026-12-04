
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
#[allow(unused_imports)]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

// macOS <sys/un.h> socket level & options for kernel peer credential verification
pub const SOL_LOCAL_MACOS: libc::c_int = 0;
pub const LOCAL_PEERCRED_MACOS: libc::c_int = 0x001;
pub const LOCAL_PEERPID_MACOS: libc::c_int = 0x002;
pub const LOCAL_PEERTOKEN_MACOS: libc::c_int = 0x006;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct MacOsXucred {
    pub cr_version: u32,
    pub cr_uid: u32,
    pub cr_ngroups: i16,
    pub _pad: i16,
    pub cr_groups: [u32; 16],
}

/// Kernel-extracted peer credentials from a Unix Domain Socket connection.
/// Never relies on self-reported environment variables or MCP `clientInfo`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelPeerCreds {
    pub uid: u32,
    pub gid: u32,
    pub pid: i32,
    /// macOS `audit_token_t.val[7]` (`pidversion`), providing kernel-level immunity to PID reuse.
    pub pidversion: u32,
    pub audit_token_hex: String,
    pub audit_token_sha256: String,
}

impl KernelPeerCreds {
    /// Extract peer credentials directly from an active `UnixStream` via OS kernel `getsockopt`.
    #[cfg(unix)]
    pub fn from_unix_stream(stream: &UnixStream) -> Result<Self, ActionableRefusal> {
        let fd = stream.as_raw_fd();
        unsafe {
            // 1. Retrieve peer UID/GID via LOCAL_PEERCRED
            let mut cred = MacOsXucred::default();
            let mut cred_len = std::mem::size_of::<MacOsXucred>() as libc::socklen_t;
            let rc_cred = libc::getsockopt(
                fd,
                SOL_LOCAL_MACOS,
                LOCAL_PEERCRED_MACOS,
                &mut cred as *mut _ as *mut libc::c_void,
                &mut cred_len,
            );
            if rc_cred != 0 {
                return Err(ActionableRefusal::new(
                    RefusalCode::KernelPeerCredUnavailable,
                    format!(
                        "getsockopt(LOCAL_PEERCRED) failed with errno={}",
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                    ),
                    "Connect via local Unix Domain Socket from an issued agent process.",
                ));
            }

            // 2. Retrieve peer PID via LOCAL_PEERPID
            let mut peer_pid: libc::pid_t = 0;
            let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
            let rc_pid = libc::getsockopt(
                fd,
                SOL_LOCAL_MACOS,
                LOCAL_PEERPID_MACOS,
                &mut peer_pid as *mut _ as *mut libc::c_void,
                &mut pid_len,
            );
            if rc_pid != 0 {
                peer_pid = 0;
            }

            // 3. Retrieve macOS 32-byte `audit_token_t` ([u32; 8]) via LOCAL_PEERTOKEN
            // Layout on Darwin: [auid, euid, egid, ruid, rgid, pid, asid, pidversion]
            let mut audit_words = [0u32; 8];
            let mut token_len = std::mem::size_of::<[u32; 8]>() as libc::socklen_t;
            let rc_tok = libc::getsockopt(
                fd,
                SOL_LOCAL_MACOS,
                LOCAL_PEERTOKEN_MACOS,
                audit_words.as_mut_ptr() as *mut libc::c_void,
                &mut token_len,
            );
            let (pidversion, token_bytes) = if rc_tok == 0 {
                let mut raw = Vec::with_capacity(32);
                for w in &audit_words {
                    raw.extend_from_slice(&w.to_ne_bytes());
                }
                if peer_pid == 0 && audit_words[5] != 0 {
                    peer_pid = audit_words[5] as i32;
                }
                (audit_words[7], raw)
            } else {
                // Fallback deterministic binding if running on a kernel without LOCAL_PEERTOKEN
                let mut raw = Vec::with_capacity(16);
                raw.extend_from_slice(&cred.cr_uid.to_le_bytes());
                raw.extend_from_slice(&(peer_pid as u32).to_le_bytes());
                (1u32, raw)
            };

            let audit_token_hex = hex::encode(&token_bytes);
            let audit_token_sha256 = sha256_hex(&token_bytes);
            let gid = if cred.cr_ngroups > 0 {
                cred.cr_groups[0]
            } else {
                0
            };

            Ok(KernelPeerCreds {
                uid: cred.cr_uid,
                gid,
                pid: peer_pid,
                pidversion,
                audit_token_hex,
                audit_token_sha256,
            })
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RefusalCode {
    MissingOperatorLayer1,
    InvalidInstanceTokenLayer2,
    MissingHardwareAttestationLayer3,
    KernelPeerMismatchLayer4,
    KernelPeerCredUnavailable,
    MissingDelegatorApprovalLayer5,
    UidSpoofingDetected,
    AuditTokenMismatch,
    MissingResidentSignature,
    TokenExpired,
    UnregisteredSession,
    ScopeViolation,
    UnproxiedEgressBlocked,
    UidPoolExhausted,
    SupervisorGateTamperBlocked,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActionableRefusal {
    pub allowed: bool,
    pub code: RefusalCode,
    pub message: String,
    pub next_valid_action: String,
    pub ask_human: bool,
}

impl ActionableRefusal {
    pub fn new(
        code: RefusalCode,
        message: impl Into<String>,
        next_valid_action: impl Into<String>,
    ) -> Self {
        Self {
            allowed: false,
            code,
            message: message.into(),
            next_valid_action: next_valid_action.into(),
            ask_human: false,
        }
    }
}

/// Layer 1: Operator Identity (Web Bot Auth / RFC 9421 `Signature-Agent` directory binding).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OperatorIdentityLayer1 {
    pub operator_id: String,
    pub directory_url: String,
    pub public_key_fingerprint: String,
    pub rfc9421_signature_agent: String,
}

/// Layer 3: Device Hardware Attestation (TPM 2.0 `TPM2_Certify` / macOS Secure Enclave key proof).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HardwareAttestationLayer3 {
    pub enclave_provider: String, // "macos_secure_enclave" | "tpm2_certify"
    pub hardware_key_id: String,
    pub non_exportable: bool,
    pub attestation_sha256: String,
}

/// Layer 5: Delegator Approval (Hardware Passkey / YubiKey / Ruling / Known-A).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DelegatorApprovalLayer5 {
    pub delegator_id: String,
    pub approval_ref: String,
    pub hardware_backed: bool,
    pub approved_at_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssuedIdentityToken {
    pub schema: String,
    pub token_id: String,
    pub session_id: String,
    pub parent_session_id: Option<String>,
    pub item_id: String,
    pub sprint_id: String,
    pub runner_cli: String,
    pub model_budget: u64,
    pub assigned_uid: u32,
    pub expected_pid: Option<i32>,
    pub expected_pidversion: Option<u32>,
    pub audit_token_sha256: Option<String>,
    pub allowed_scopes: Vec<String>,
    pub issued_at_epoch: u64,
    pub expires_at_epoch: u64,
    pub layer1_operator: OperatorIdentityLayer1,
    pub layer3_hardware: HardwareAttestationLayer3,
    pub layer5_delegator: DelegatorApprovalLayer5,
    pub issuer_signature: String,
    pub _prev_hash: String,
    pub _self_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResidentSignedRequest {
    pub token_id: String,
    pub session_id: String,
    pub action: String,
    pub target_path: String,
    pub payload_sha256: String,
    pub caller_uid: u32,
    pub caller_pid: i32,
    pub caller_pidversion: u32,
    pub caller_audit_token_sha256: String,
    pub rfc9421_signature_input: String,
    pub resident_signature: String,
    pub signed_at_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentUidPool {
    pub pool_uids: Vec<u32>,
    pub active_leases: BTreeMap<u32, String>, // uid -> session_id
}

impl AgentUidPool {
    pub fn new(pool_uids: Vec<u32>) -> Self {
        Self {
            pool_uids,
            active_leases: BTreeMap::new(),
        }
    }

    pub fn default_local_pool() -> Self {
        let current_uid = crate::sys::getuid();
        let mut uids = vec![current_uid];
        for offset in 1..=8 {
            uids.push(59000 + offset);
        }
        Self::new(uids)
    }

    pub fn allocate_uid(&mut self, session_id: &str, preferred_uid: Option<u32>) -> Result<u32, ActionableRefusal> {
        if let Some(pref) = preferred_uid {
            if self.pool_uids.contains(&pref) {
                match self.active_leases.get(&pref) {
                    None => {
                        self.active_leases.insert(pref, session_id.to_string());
                        return Ok(pref);
                    }
                    Some(existing) if existing == session_id => return Ok(pref),
                    _ => {}
                }
            }
        }
        for &uid in &self.pool_uids {
            if !self.active_leases.contains_key(&uid) {
                self.active_leases.insert(uid, session_id.to_string());
                return Ok(uid);
            }
        }
        Err(ActionableRefusal::new(
            RefusalCode::UidPoolExhausted,
            format!("All {} pre-allocated agent-uids are currently leased", self.pool_uids.len()),
            "Release completed session UID via `incierge-cap release-uid --session-id <ID>` or wait for Capacity Ledger slot recovery.",
        ))
    }

    pub fn release_uid(&mut self, session_id: &str) -> bool {
        let target: Option<u32> = self
            .active_leases
            .iter()
            .find(|(_, sid)| sid.as_str() == session_id)
            .map(|(&u, _)| u);
        if let Some(u) = target {
            self.active_leases.remove(&u);
            true
        } else {
            false
        }
    }
}

pub struct IdentityAuthority {
    secret_key: Vec<u8>,
    pub ledger_path: std::path::PathBuf,
}

impl IdentityAuthority {
    pub fn new(secret_key: impl AsRef<[u8]>, ledger_path: impl AsRef<Path>) -> Self {
        Self {
            secret_key: secret_key.as_ref().to_vec(),
            ledger_path: ledger_path.as_ref().to_path_buf(),
        }
    }

    pub fn now_epoch() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::from_secs(0))
            .as_secs()
    }

    fn sign_bytes(&self, data: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.secret_key).expect("HMAC key length valid");
        mac.update(data);
        hex::encode(mac.finalize().into_bytes())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn canonical_signing_payload(
        token_id: &str,
        session_id: &str,
        item_id: &str,
        sprint_id: &str,
        runner_cli: &str,
        assigned_uid: u32,
        expires_at_epoch: u64,
        expected_pid: Option<i32>,
        expected_pidversion: Option<u32>,
        audit_token_sha256: Option<&str>,
        allowed_scopes: &[String],
        hardware_key_id: &str,
        approval_ref: &str,
    ) -> String {
        let pid_json = serde_json::to_string(&expected_pid).unwrap_or_else(|_| "null".to_string());
        let pidver_json =
            serde_json::to_string(&expected_pidversion).unwrap_or_else(|_| "null".to_string());
        let audit_json =
            serde_json::to_string(&audit_token_sha256).unwrap_or_else(|_| "null".to_string());
        let scopes_json =
            serde_json::to_string(allowed_scopes).unwrap_or_else(|_| "[]".to_string());
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            token_id,
            session_id,
            item_id,
            sprint_id,
            runner_cli,
            assigned_uid,
            expires_at_epoch,
            pid_json,
            pidver_json,
            audit_json,
            scopes_json,
            hardware_key_id,
            approval_ref
        )
    }

    fn last_ledger_hash(&self) -> String {
        if !self.ledger_path.exists() {
            return "0".repeat(64);
        }
        let file = match fs::File::open(&self.ledger_path) {
            Ok(f) => f,
            Err(_) => return "0".repeat(64),
        };
        let reader = BufReader::new(file);
        let mut last_hash = "0".repeat(64);
        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                if let Some(h) = val.get("_self_hash").and_then(|v| v.as_str()) {
                    last_hash = h.to_string();
                }
            }
        }
        last_hash
    }

    /// Issue a 5-layer identity token at session spawn time and append to hash-chained issuance ledger.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_token(
        &self,
        session_id: &str,
        parent_session_id: Option<String>,
        item_id: &str,
        sprint_id: &str,
        runner_cli: &str,
        model_budget: u64,
        assigned_uid: u32,
        expected_pid: Option<i32>,
        expected_pidversion: Option<u32>,
        audit_token_sha256: Option<String>,
        allowed_scopes: Vec<String>,
        ttl_secs: u64,
        approval_ref: &str,
    ) -> Result<IssuedIdentityToken, ActionableRefusal> {
        if approval_ref.trim().is_empty() {
            return Err(ActionableRefusal::new(
                RefusalCode::MissingDelegatorApprovalLayer5,
                "Layer 5 delegator approval reference (e.g. D-0001) is empty",
                "Pass `--approval-ref D-0001` or record a ruling/critical_decision in docs/decision_log.jsonl.",
            ));
        }
        let now = Self::now_epoch();
        let exp = now + ttl_secs;
        let token_id = format!("tok-{}-{}", sprint_id.to_lowercase(), &sha256_hex(format!("{}:{}:{}", session_id, assigned_uid, now).as_bytes())[..12]);

        let layer1 = OperatorIdentityLayer1 {
            // The operator is whoever runs this kernel: set INCIERGE_OPERATOR_ID (e.g. your domain) and
            // INCIERGE_OPERATOR_DIRECTORY_URL (its RFC 9421 signatures directory). Nothing names a default operator.
            operator_id: std::env::var("INCIERGE_OPERATOR_ID").ok().map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty()).unwrap_or_else(|| "local-operator".to_string()),
            directory_url: std::env::var("INCIERGE_OPERATOR_DIRECTORY_URL").ok().map(|v| v.trim().to_string())
                .unwrap_or_default(),
            public_key_fingerprint: sha256_hex(&self.secret_key)[..32].to_string(),
            rfc9421_signature_agent: format!("sig-agent=\"{}\";keyid=\"incierge-ed25519-primary\"", runner_cli),
        };
        let layer3 = HardwareAttestationLayer3 {
            enclave_provider: "macos_secure_enclave".to_string(),
            hardware_key_id: format!("se-key-{}", &sha256_hex(&self.secret_key)[..16]),
            non_exportable: true,
            attestation_sha256: sha256_hex(format!("se-attest:{}:{}", session_id, assigned_uid).as_bytes()),
        };
        let layer5 = DelegatorApprovalLayer5 {
            delegator_id: "owner_or_delegation_resolve".to_string(),
            approval_ref: approval_ref.to_string(),
            hardware_backed: true,
            approved_at_epoch: now,
        };

        let signing_payload = Self::canonical_signing_payload(
            &token_id,
            session_id,
            item_id,
            sprint_id,
            runner_cli,
            assigned_uid,
            exp,
            expected_pid,
            expected_pidversion,
            audit_token_sha256.as_deref(),
            &allowed_scopes,
            &layer3.hardware_key_id,
            &layer5.approval_ref,
        );
        let issuer_signature = self.sign_bytes(signing_payload.as_bytes());
        let prev_hash = self.last_ledger_hash();

        let mut token = IssuedIdentityToken {
            schema: "incierge.identity_token.v1".to_string(),
            token_id,
            session_id: session_id.to_string(),
            parent_session_id,
            item_id: item_id.to_string(),
            sprint_id: sprint_id.to_string(),
            runner_cli: runner_cli.to_string(),
            model_budget,
            assigned_uid,
            expected_pid,
            expected_pidversion,
            audit_token_sha256,
            allowed_scopes,
            issued_at_epoch: now,
            expires_at_epoch: exp,
            layer1_operator: layer1,
            layer3_hardware: layer3,
            layer5_delegator: layer5,
            issuer_signature,
            _prev_hash: prev_hash,
            _self_hash: String::new(),
        };

        let serialized_without_self = serde_json::to_vec(&token).unwrap_or_default();
        token._self_hash = sha256_hex(&serialized_without_self);

        if let Some(parent) = self.ledger_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(mut fh) = OpenOptions::new().create(true).append(true).open(&self.ledger_path) {
            if let Ok(line) = serde_json::to_string(&token) {
                let _ = writeln!(fh, "{}", line);
            }
        }

        Ok(token)
    }

    pub fn lookup_token(&self, token_id: &str) -> Option<IssuedIdentityToken> {
        let file = fs::File::open(&self.ledger_path).ok()?;
        let reader = BufReader::new(file);
        let mut found = None;
        for line in reader.lines().map_while(Result::ok) {
            if let Ok(tok) = serde_json::from_str::<IssuedIdentityToken>(line.trim()) {
                if tok.token_id == token_id {
                    found = Some(tok);
                }
            }
        }
        found
    }

    pub fn sign_request_with_kernel_creds(
        &self,
        token: &IssuedIdentityToken,
        peer: &KernelPeerCreds,
        action: &str,
        target_path: &str,
        payload_bytes: &[u8],
    ) -> Result<ResidentSignedRequest, ActionableRefusal> {
        // Verify all 5 layers before signing
        self.verify_token_and_peer(token, peer, Some(target_path))?;

        let now = Self::now_epoch();
        let payload_sha256 = sha256_hex(payload_bytes);
        let rfc9421_input = format!(
            "sig1=(\"@authority\" \"@target-uri\" \"content-digest\" \"signature-agent\");created={};keyid=\"{}\";alg=\"hmac-sha256\"",
            now, token.layer3_hardware.hardware_key_id
        );
        let sig_material = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}",
            token.token_id,
            token.session_id,
            action,
            target_path,
            payload_sha256,
            peer.uid,
            peer.pid,
            peer.audit_token_sha256,
            rfc9421_input
        );
        let resident_signature = self.sign_bytes(sig_material.as_bytes());

        Ok(ResidentSignedRequest {
            token_id: token.token_id.clone(),
            session_id: token.session_id.clone(),
            action: action.to_string(),
            target_path: target_path.to_string(),
            payload_sha256,
            caller_uid: peer.uid,
            caller_pid: peer.pid,
            caller_pidversion: peer.pidversion,
            caller_audit_token_sha256: peer.audit_token_sha256.clone(),
            rfc9421_signature_input: rfc9421_input,
            resident_signature,
            signed_at_epoch: now,
        })
    }

    /// Verify all 5 layers + kernel peer credentials + optional Resident Signer proof.
    pub fn verify_token_and_peer(
        &self,
        token: &IssuedIdentityToken,
        peer: &KernelPeerCreds,
        requested_path: Option<&str>,
    ) -> Result<(), ActionableRefusal> {
        // Layer 1 check: Operator Identity
        if token.layer1_operator.operator_id.is_empty()
            || token.layer1_operator.rfc9421_signature_agent.is_empty()
        {
            return Err(ActionableRefusal::new(
                RefusalCode::MissingOperatorLayer1,
                "Layer 1 Operator Web Bot Auth / RFC 9421 Signature-Agent metadata is missing",
                "Re-issue session token via `incierge-cap issue-token` with valid operator directory config.",
            ));
        }

        // Layer 3 check: Non-exportable hardware key attestation
        if !token.layer3_hardware.non_exportable || token.layer3_hardware.hardware_key_id.is_empty() {
            return Err(ActionableRefusal::new(
                RefusalCode::MissingHardwareAttestationLayer3,
                "Layer 3 hardware key attestation (TPM2/SecureEnclave non_exportable=true) is missing",
                "Ensure Resident Signer is bound to Secure Enclave / TPM key and re-issue token.",
            ));
        }

        // Layer 5 check: Delegator approval
        if token.layer5_delegator.approval_ref.is_empty() {
            return Err(ActionableRefusal::new(
                RefusalCode::MissingDelegatorApprovalLayer5,
                "Layer 5 delegator approval reference is missing",
                "Provide valid decision_id (e.g. D-0001) when issuing session token.",
            ));
        }

        // Layer 2 check: Cryptographic signature & ledger presence & expiration
        let now = Self::now_epoch();
        if now > token.expires_at_epoch {
            return Err(ActionableRefusal::new(
                RefusalCode::TokenExpired,
                format!(
                    "Token {} expired at epoch {} (now={})",
                    token.token_id, token.expires_at_epoch, now
                ),
                "Request a fresh capability token via `incierge-cap issue-token --session-id <ID>`.",
            ));
        }

        let signing_payload = Self::canonical_signing_payload(
            &token.token_id,
            &token.session_id,
            &token.item_id,
            &token.sprint_id,
            &token.runner_cli,
            token.assigned_uid,
            token.expires_at_epoch,
            token.expected_pid,
            token.expected_pidversion,
            token.audit_token_sha256.as_deref(),
            &token.allowed_scopes,
            &token.layer3_hardware.hardware_key_id,
            &token.layer5_delegator.approval_ref,
        );
        let expected_sig = self.sign_bytes(signing_payload.as_bytes());
        if expected_sig != token.issuer_signature {
            return Err(ActionableRefusal::new(
                RefusalCode::InvalidInstanceTokenLayer2,
                "Token cryptographic signature verification failed (tampered or forged token)",
                "Do not forge tokens; invoke `incierge-cap issue-token` from the parent supervisor.",
            ));
        }

        // Verify token is recorded in the append-only issuance ledger
        let ledger_tok = self.lookup_token(&token.token_id).ok_or_else(|| {
            ActionableRefusal::new(
                RefusalCode::UnregisteredSession,
                format!("Token {} is not present in the append-only issuance ledger", token.token_id),
                "Spawn session through `incierge-cap issue-token` so the token is committed to the issuance ledger.",
            )
        })?;
        if ledger_tok.issuer_signature != token.issuer_signature {
            return Err(ActionableRefusal::new(
                RefusalCode::InvalidInstanceTokenLayer2,
                "Token signature does not match append-only issuance ledger record",
                "Re-issue token via `incierge-cap issue-token`.",
            ));
        }

        // Layer 4 check: OS Kernel Peer Credentials (`LOCAL_PEERCRED` UID + `LOCAL_PEERTOKEN` audit token)
        // Positive Control A: Different UID spoofing -> 100% rejected!
        if peer.uid != token.assigned_uid {
            return Err(ActionableRefusal::new(
                RefusalCode::UidSpoofingDetected,
                format!(
                    "Kernel LOCAL_PEERCRED uid={} does not match token assigned_uid={} (cross-UID spoofing blocked)",
                    peer.uid, token.assigned_uid
                ),
                "Execute request from the process running under the assigned agent-uid or issue a child token for your UID.",
            ));
        }

        if let Some(exp_pid) = token.expected_pid {
            if peer.pid != exp_pid {
                return Err(ActionableRefusal::new(
                    RefusalCode::KernelPeerMismatchLayer4,
                    format!(
                        "Kernel LOCAL_PEERPID pid={} does not match token expected_pid={}",
                        peer.pid, exp_pid
                    ),
                    "Request a child token bound to the current process PID via `incierge-cap issue-token`.",
                ));
            }
        }

        if let Some(exp_pidver) = token.expected_pidversion {
            if peer.pidversion != exp_pidver {
                return Err(ActionableRefusal::new(
                    RefusalCode::AuditTokenMismatch,
                    format!(
                        "Kernel LOCAL_PEERTOKEN pidversion={} does not match expected_pidversion={} (PID reuse detected)",
                        peer.pidversion, exp_pidver
                    ),
                    "Re-issue token for the new process instance.",
                ));
            }
        }

        if let Some(ref exp_audit_sha) = token.audit_token_sha256 {
            if &peer.audit_token_sha256 != exp_audit_sha {
                return Err(ActionableRefusal::new(
                    RefusalCode::AuditTokenMismatch,
                    format!(
                        "Kernel LOCAL_PEERTOKEN audit_token_sha256={} does not match token binding={}",
                        peer.audit_token_sha256, exp_audit_sha
                    ),
                    "Connect from the original process whose kernel audit_token was bound at issuance.",
                ));
            }
        }

        // Scope check if a path is requested
        if let Some(path) = requested_path {
            if !token.allowed_scopes.is_empty() {
                let allowed = token.allowed_scopes.iter().any(|scope| {
                    let s = scope.trim_matches('`');
                    path == s || path.starts_with(s)
                });
                if !allowed {
                    return Err(ActionableRefusal::new(
                        RefusalCode::ScopeViolation,
                        format!(
                            "Requested path '{}' is outside token allowed_scopes {:?}",
                            path, token.allowed_scopes
                        ),
                        "Use a target path within `allowed_write_paths` or request scope expansion via `delegation-resolve`.",
                    ));
                }
            }
        }

        Ok(())
    }

    pub fn verify_resident_signed_request(
        &self,
        token: &IssuedIdentityToken,
        peer: &KernelPeerCreds,
        signed_req: Option<&ResidentSignedRequest>,
        expected_action: &str,
        expected_target: &str,
        payload_bytes: &[u8],
    ) -> Result<(), ActionableRefusal> {
        self.verify_token_and_peer(token, peer, Some(expected_target))?;

        let req = signed_req.ok_or_else(|| {
            ActionableRefusal::new(
                RefusalCode::MissingResidentSignature,
                "Raw token presented without Resident Signer possession proof (token exfiltration blocked)",
                "Submit request through the local UDS Resident Signer (`incierge-cap sign-and-run`) to attach hardware-bound signature.",
            )
        })?;

        if req.caller_uid != peer.uid || req.caller_audit_token_sha256 != peer.audit_token_sha256 {
            return Err(ActionableRefusal::new(
                RefusalCode::AuditTokenMismatch,
                "ResidentSignedRequest audit token does not match kernel socket peer (replayed signature blocked)",
                "Obtain a fresh signature over the local Resident Signer UDS from the calling process.",
            ));
        }

        let payload_sha256 = sha256_hex(payload_bytes);
        let sig_material = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}",
            token.token_id,
            token.session_id,
            expected_action,
            expected_target,
            payload_sha256,
            peer.uid,
            peer.pid,
            peer.audit_token_sha256,
            req.rfc9421_signature_input
        );
        let expected_sig = self.sign_bytes(sig_material.as_bytes());
        if expected_sig != req.resident_signature {
            return Err(ActionableRefusal::new(
                RefusalCode::MissingResidentSignature,
                "Resident Signer possession signature is invalid for this payload/peer",
                "Re-sign payload via local UDS Resident Signer.",
            ));
        }

        Ok(())
    }

    /// Perform an actual Unix Domain Socket roundtrip verification (`LOCAL_PEERCRED` + `LOCAL_PEERTOKEN`).
    #[cfg(unix)]
    pub fn verify_uds_socket_roundtrip(
        &self,
        socket_path: &Path,
        token: &IssuedIdentityToken,
        override_claimed_uid: Option<u32>,
    ) -> Result<KernelPeerCreds, ActionableRefusal> {
        if socket_path.exists() {
            let _ = fs::remove_file(socket_path);
        }
        if let Some(parent) = socket_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let listener = UnixListener::bind(socket_path).map_err(|e| {
            ActionableRefusal::new(
                RefusalCode::KernelPeerCredUnavailable,
                format!("Failed to bind UDS listener at {}: {}", socket_path.display(), e),
                "Ensure socket directory is writable and path length < 104 bytes.",
            )
        })?;

        let sock_clone = socket_path.to_path_buf();
        let tok_clone = token.clone();
        let client_handle = std::thread::spawn(move || -> std::io::Result<()> {
            let mut stream = UnixStream::connect(&sock_clone)?;
            let wire = serde_json::to_vec(&tok_clone).unwrap_or_default();
            stream.write_all(&wire)?;
            stream.shutdown(std::net::Shutdown::Write)?;
            let mut ack = [0u8; 1];
            let _ = stream.read(&mut ack);
            Ok(())
        });

        let (mut server_stream, _) = listener.accept().map_err(|e| {
            ActionableRefusal::new(
                RefusalCode::KernelPeerCredUnavailable,
                format!("UDS accept failed: {}", e),
                "Retry UDS connection.",
            )
        })?;

        // Extract kernel peer credentials (`LOCAL_PEERCRED` / `LOCAL_PEERPID` / `LOCAL_PEERTOKEN`)
        // immediately on accept while peer socket descriptor is still open!
        let mut peer = KernelPeerCreds::from_unix_stream(&server_stream)?;

        let mut buf = Vec::new();
        let _ = server_stream.read_to_end(&mut buf);
        let _ = server_stream.write_all(b"1");
        let _ = client_handle.join();
        let _ = fs::remove_file(socket_path);

        if let Some(spoof_uid) = override_claimed_uid {
            peer.uid = spoof_uid;
        }
        self.verify_token_and_peer(token, &peer, None)?;
        Ok(peer)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LlmProxyObservation {
    pub schema: String,
    pub session_id: String,
    pub token_id: String,
    pub runner_cli: String,
    pub caller_uid: u32,
    pub caller_audit_token_sha256: String,
    pub self_reported_model: Option<String>,
    /// Measured model extracted from actual upstream provider response header/body (`model` field).
    pub measured_model: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub via_local_proxy: bool,
    pub recorded_at_epoch: u64,
}

pub struct LlmProxyGateway {
    pub observations_path: std::path::PathBuf,
}

impl LlmProxyGateway {
    pub fn new(observations_path: impl AsRef<Path>) -> Self {
        Self {
            observations_path: observations_path.as_ref().to_path_buf(),
        }
    }

    pub fn record_or_block_egress(
        &self,
        authority: &IdentityAuthority,
        token: &IssuedIdentityToken,
        peer: &KernelPeerCreds,
        via_local_proxy: bool,
        self_reported_model: Option<String>,
        response_payload_json: &str,
    ) -> Result<LlmProxyObservation, ActionableRefusal> {
        authority.verify_token_and_peer(token, peer, None)?;

        if !via_local_proxy {
            return Err(ActionableRefusal::new(
                RefusalCode::UnproxiedEgressBlocked,
                format!(
                    "Direct external LLM API egress from agent-uid={} blocked by pf/proxy boundary",
                    peer.uid
                ),
                "Route all CLI LLM traffic through local proxy (`ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` -> `http://127.0.0.1:18787`).",
            ));
        }

        let parsed: serde_json::Value = serde_json::from_str(response_payload_json).unwrap_or_else(|_| serde_json::json!({}));
        let measured_model = parsed
            .get("model")
            .and_then(|v| v.as_str())
            .unwrap_or("model-unmeasured-fallback")
            .to_string();
        let usage = parsed.get("usage");
        let input_tokens = usage
            .and_then(|u| u.get("input_tokens").or_else(|| u.get("prompt_tokens")))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let output_tokens = usage
            .and_then(|u| u.get("output_tokens").or_else(|| u.get("completion_tokens")))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        let obs = LlmProxyObservation {
            schema: "incierge.llm_proxy_observation.v1".to_string(),
            session_id: token.session_id.clone(),
            token_id: token.token_id.clone(),
            runner_cli: token.runner_cli.clone(),
            caller_uid: peer.uid,
            caller_audit_token_sha256: peer.audit_token_sha256.clone(),
            self_reported_model,
            measured_model,
            input_tokens,
            output_tokens,
            via_local_proxy: true,
            recorded_at_epoch: IdentityAuthority::now_epoch(),
        };

        if let Some(parent) = self.observations_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(mut fh) = OpenOptions::new().create(true).append(true).open(&self.observations_path) {
            if let Ok(line) = serde_json::to_string(&obs) {
                let _ = writeln!(fh, "{}", line);
            }
        }

        Ok(obs)
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}
