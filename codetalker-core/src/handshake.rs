//! A real two-party handshake.
//!
//! Responder-authenticated, initiator-anonymous — the same shape as TLS with
//! server-only certificates. Two messages cross the wire and each side holds
//! only its own secrets. Neither function generates both keypairs.
//!
//! ```text
//!   Responder                                   Initiator
//!   ---------                                   ---------
//!   (id_sk, id_pk) long-term
//!   (kem_sk, kem_pk) ephemeral
//!   sig = Sign(id_sk, H(hello context))
//!            -- ResponderHello{sig_suite, id_pk, kem_pk, sig} -->
//!                                        verify sig over H(hello context)
//!                                        (ss, ct) = Encap(kem_pk)
//!            <-------- InitiatorReply{ct} ----------
//!   ss = Decap(kem_sk, ct)
//!
//!   root = HKDF(ss, info = "handshake" || H(full transcript))
//! ```
//!
//! The responder signs the hello-context hash. The finalized transcript adds
//! the signature and initiator KEM ciphertext, and its hash is bound into key
//! derivation and AEAD associated data.

use crate::error::{Error, Result};
use crate::identity::{self, Identity, SigSuite};
use crate::kdf;
use crate::kem::{Ciphertext, Kem, PublicKey, SecretKey};
use crate::transcript::Transcript;

#[derive(Clone, Debug)]
pub struct ResponderHello {
    /// Which signature suite the responder used. Announced, and therefore
    /// attacker-editable — which is why it is absorbed into the transcript the
    /// signature covers. Editing it changes the hash and the signature stops
    /// verifying, so a downgrade cannot be forced by rewriting one field.
    pub sig_suite: SigSuite,
    pub identity_pk: Vec<u8>,
    pub kem_pk: PublicKey,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct InitiatorReply {
    pub ct: Ciphertext,
}

/// Established session state, identical on both sides if the handshake worked.
pub struct Handshake {
    pub root: [u8; 32],
    pub transcript_hash: [u8; 32],
    pub kem_name: &'static str,
    pub kem_is_pq: bool,
    pub sig_suite: SigSuite,
    pub authenticated: bool,
}

/// The session root is key material and is wiped on drop, like every other
/// secret in this crate. `transcript_hash` is public and deliberately left
/// alone — it is bound into each AEAD as associated data, not kept secret.
impl Drop for Handshake {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.root.zeroize();
    }
}

impl Handshake {
    /// Whether *both* halves resist a quantum adversary. A hybrid KEM with a
    /// classical signature is post-quantum for confidentiality and not for
    /// authentication; reporting a single `is_pq` for the session would paper
    /// over exactly that distinction.
    pub fn is_fully_pq(&self) -> bool {
        self.kem_is_pq && self.sig_suite.is_pq()
    }
}

fn base_transcript(kem: &dyn Kem) -> Transcript {
    let mut t = Transcript::new(b"code-talker/handshake/v1");
    t.absorb(b"kem", kem.name().as_bytes());
    t
}

pub struct Responder<'a> {
    kem: &'a dyn Kem,
    identity: Identity,
    kem_sk: SecretKey,
    hello: ResponderHello,
    transcript: Transcript,
}

impl<'a> Responder<'a> {
    /// Generate ephemeral KEM material and sign it under the long-term identity.
    pub fn new(kem: &'a dyn Kem, identity: Identity) -> Result<Self> {
        let (kem_sk, kem_pk) = kem.keygen()?;

        let mut transcript = base_transcript(kem);
        let identity_pk = identity.public();
        let sig_suite = identity.suite();
        // Absorbed before signing, so the suite is covered by the signature.
        // Algorithm agility without this is a downgrade oracle.
        transcript.absorb(b"sig_suite", sig_suite.name().as_bytes());
        transcript.absorb(b"id_pk", &identity_pk);
        transcript.absorb(b"kem_pk", kem_pk.as_bytes());

        // Sign the transcript, not the raw key. Signing the key alone would
        // leave the signature replayable into a different session.
        let signature = identity.sign(&transcript.hash())?;

        let hello = ResponderHello { sig_suite, identity_pk, kem_pk, signature };
        Ok(Responder { kem, identity, kem_sk, hello, transcript })
    }

    pub fn hello(&self) -> ResponderHello {
        self.hello.clone()
    }

    pub fn identity_public(&self) -> Vec<u8> {
        self.identity.public()
    }

    /// Consume the initiator's reply and derive the session root.
    pub fn accept(mut self, reply: &InitiatorReply, authenticated: bool) -> Result<Handshake> {
        let ss = self.kem.decapsulate(&self.kem_sk, &reply.ct)?;

        self.transcript.absorb(b"sig", &self.hello.signature);
        self.transcript.absorb(b"ct", reply.ct.as_bytes());
        let th = self.transcript.hash();

        let mut root = [0u8; 32];
        let mut info = Vec::with_capacity(9 + 32);
        info.extend_from_slice(b"handshake");
        info.extend_from_slice(&th);
        kdf::derive(ss.as_bytes(), &info, &mut root)?;

        Ok(Handshake {
            root,
            transcript_hash: th,
            kem_name: self.kem.name(),
            kem_is_pq: self.kem.is_pq(),
            sig_suite: self.hello.sig_suite,
            authenticated,
        })
    }
}

/// Run the initiator side against a received hello.
///
/// `verify_identity` is the ablation switch. With it off the handshake still
/// completes — which is exactly the danger, because success is indistinguishable
/// from a session with an attacker in the middle.
pub fn initiate(
    kem: &dyn Kem,
    hello: &ResponderHello,
    verify_identity: bool,
    expected_identity: Option<&[u8]>,
) -> Result<(Handshake, InitiatorReply)> {
    let mut transcript = base_transcript(kem);
    transcript.absorb(b"sig_suite", hello.sig_suite.name().as_bytes());
    transcript.absorb(b"id_pk", &hello.identity_pk);
    transcript.absorb(b"kem_pk", hello.kem_pk.as_bytes());

    if verify_identity {
        // Pinning: a valid signature from the wrong key is still the wrong peer.
        if let Some(expected) = expected_identity {
            if expected != hello.identity_pk.as_slice() {
                return Err(Error::Auth("identity key does not match the pinned peer"));
            }
        }
        // A suite this build cannot verify must be refused outright. Carrying
        // on would mean accepting a peer whose signature was never checked.
        if !hello.sig_suite.is_available() {
            return Err(Error::BackendUnavailable(
                "the peer's signature suite is not compiled into this build",
            ));
        }
        identity::verify(
            hello.sig_suite,
            &hello.identity_pk,
            &transcript.hash(),
            &hello.signature,
        )?;
    }

    let (ss, ct) = kem.encapsulate(&hello.kem_pk)?;

    transcript.absorb(b"sig", &hello.signature);
    transcript.absorb(b"ct", ct.as_bytes());
    let th = transcript.hash();

    let mut root = [0u8; 32];
    let mut info = Vec::with_capacity(9 + 32);
    info.extend_from_slice(b"handshake");
    info.extend_from_slice(&th);
    kdf::derive(ss.as_bytes(), &info, &mut root)?;

    Ok((
        Handshake {
            root,
            transcript_hash: th,
            kem_name: kem.name(),
            kem_is_pq: kem.is_pq(),
            sig_suite: hello.sig_suite,
            authenticated: verify_identity,
        },
        InitiatorReply { ct },
    ))
}
