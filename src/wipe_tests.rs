//! No heap block is freed with the `hmac-secret` output or salts, the PIN/UV shared
//! secret, the new PIN, the PIN token, a `largeBlobKey` or the encrypted reply still
//! in it. The test allocator copies every byte
//! buffer a thread frees inside [`freed_by`] just before it is freed; the tests
//! then look for the secrets in those copies. Not covered: copies on the stack,
//! and blocks of other types, whose padding may not be read. The one such block
//! that holds an output, `Assertion::extensions`, is checked by value.

use crate::crypto::{agreement, rand};
use crate::ctaphid::read_response;
use crate::encrypt::cose::CoseKey;
use crate::encrypt::p256::P256Key;
use crate::encrypt::shared_secret::SharedSecret;
use crate::encrypt::shared_secret2::SharedSecret2;
use crate::fidokey::credential_management::collect_credentials;
use crate::fidokey::credential_management::credential_management_command::{self, SubCommand};
use crate::fidokey::credential_management::credential_management_response;
use crate::fidokey::get_assertion::collect_assertions;
use crate::fidokey::get_assertion::get_assertion_params::{
    Assertion, Extension, GetAssertionArgsBuilder,
};
use crate::fidokey::get_assertion::get_assertion_response::parse_cbor;
use crate::fidokey::make_credential::{make_credential_response, Extension as Mext};
use crate::fidokey::pin::client_pin::padding_pin_64;
use crate::fidokey::read_packet;
use crate::hmac_ext::join_salts;
use crate::pin_uv_auth_protocol::PinUvAuthSharedSecret;
use crate::util_ciborium::ToValue;
use ciborium::value::Value;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ptr;
use zeroize::{Zeroize, Zeroizing};

const LOG_SIZE: usize = 1 << 20;

struct Recorder;

#[global_allocator]
static RECORDER: Recorder = Recorder;

thread_local! {
    /// The log of the running [`freed_by`]: its start and the bytes it needs.
    static LOG: Cell<Option<(*mut u8, usize)>> = const { Cell::new(None) };
}

// SAFETY: every call goes to `System`, and nothing here panics or allocates.
// `dealloc` reads a block only inside `freed_by`, and only one of alignment 1: a
// byte buffer (`Vec<u8>`, `String`, a boxed secret), which has no padding and is
// allocated zeroed, spare capacity too. `freed_by`'s caller vouches that nothing
// uninitialized was written to it since. The default `realloc` allocates, copies
// and frees, so a block a growing buffer leaves behind is recorded too.
unsafe impl GlobalAlloc for Recorder {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if let (1, Ok(Some((log, used)))) = (layout.align(), LOG.try_with(Cell::get)) {
            // One zero byte more, so that two blocks never read as one.
            let end = used.saturating_add(layout.size()).saturating_add(1);
            // A block that does not fit is only counted: `freed_by` reports it.
            if end <= LOG_SIZE {
                ptr::copy_nonoverlapping(block, log.add(used), layout.size());
            }
            let _ = LOG.try_with(|cell| cell.set(Some((log, end))));
        }
        System.dealloc(block, layout)
    }
}

/// Ends the recording when dropped, so a panic in the recorded call ends it
/// before the log is freed.
struct Recording;

impl Drop for Recording {
    fn drop(&mut self) {
        LOG.set(None);
    }
}

/// Runs `call` and returns its result with the bytes of every byte buffer it
/// freed.
///
/// # Safety
///
/// Every block of alignment 1 that `call` frees must be initialized in full: none
/// may hold uninitialized bytes written to it, such as those of a `MaybeUninit`.
unsafe fn freed_by<T>(call: impl FnOnce() -> T) -> (T, Vec<u8>) {
    let mut log = vec![0u8; LOG_SIZE];
    LOG.set(Some((log.as_mut_ptr(), 0)));
    let recording = Recording;
    let result = call();
    let (_, used) = LOG.get().unwrap();
    drop(recording);
    assert!(used <= LOG_SIZE, "the log is full");
    log.truncate(used);
    (result, log)
}

/// Whether any 16-byte piece of `secret` is in `freed`.
fn holds(freed: &[u8], secret: &[u8]) -> bool {
    let mut pieces = secret.as_chunks::<16>().0.iter();
    pieces.any(|piece| freed.windows(16).any(|window| window == piece))
}

/// `len` bytes without a repeated 16-byte piece.
fn pattern(first: u8, len: u8) -> Vec<u8> {
    (0..len).map(|i| first.wrapping_add(i)).collect()
}

/// A shared secret of each protocol, with its bytes.
fn shared_secrets() -> [(PinUvAuthSharedSecret, Vec<u8>); 2] {
    let (one, two) = (pattern(0x10, 32), pattern(0x40, 64));
    let public_key = CoseKey::default();
    let mut first = SharedSecret::default();
    first.secret.copy_from_slice(&one);
    let mut second = SharedSecret2 {
        secret: Box::new(Zeroizing::new([0; 64])),
        public_key,
    };
    second.secret.copy_from_slice(&two);
    [
        (PinUvAuthSharedSecret::One(first), one),
        (PinUvAuthSharedSecret::Two(second), two),
    ]
}

fn cbor(map: Vec<(Value, Value)>) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&Value::Map(map), &mut bytes).unwrap();
    bytes
}

/// A `getAssertion` reply that carries `encrypted` as its `hmac-secret`, followed
/// by the fields of `rest`.
fn reply(encrypted: &[u8], rest: Vec<(Value, Value)>) -> Vec<u8> {
    let mut auth_data = vec![0xee; 32];
    auth_data.extend([0x81, 0, 0, 0, 1]); // UP and ED, then signCount
    auth_data.extend(cbor(vec![(
        "hmac-secret".to_value(),
        encrypted.to_vec().to_value(),
    )]));
    let mut map = vec![(2.to_value(), auth_data.to_value())];
    map.extend(rest);
    cbor(map)
}

/// Parses a reply and drops the shared secret, as at the end of a request.
fn parse_and_drop(reply: &[u8], shared_secret: PinUvAuthSharedSecret) -> anyhow::Result<Assertion> {
    parse_cbor(reply, Some(&shared_secret), false)
}

fn outputs(assertion: &Assertion) -> Vec<u8> {
    match &assertion.extensions[..] {
        [Extension::HmacSecret(Some(one))] => one.to_vec(),
        [Extension::HmacSecret2(Some((one, two)))] => [*one, *two].concat(),
        other => panic!("unexpected extensions: {:?}", other),
    }
}

/// The recorder sees a plain buffer that is freed, and one left by a growing
/// buffer, and nothing of a buffer that wipes itself.
#[test]
fn test_recorder_sees_unwiped_blocks() {
    let secret = pattern(0x80, 32);
    // SAFETY: only byte buffers made from `secret` and zeros are freed.
    let (_, freed) = unsafe { freed_by(|| drop(secret.to_vec())) };
    assert!(holds(&freed, &secret));
    // SAFETY: only byte buffers made from `secret` and zeros are freed.
    let (grown, freed) = unsafe {
        freed_by(|| {
            let mut grown = secret.to_vec();
            grown.extend([0; 64]);
            grown
        })
    };
    assert!(holds(&freed, &secret) && grown.len() == 96);
    // SAFETY: only byte buffers made from `secret` and zeros are freed.
    let (_, freed) = unsafe { freed_by(|| drop(Zeroizing::new(secret.to_vec()))) };
    assert!(!holds(&freed, &secret));
}

/// A panic in the recorded call ends the recording, and a call that frees more
/// than the log holds is reported.
#[test]
fn test_recorder_ends_with_its_call() {
    // SAFETY: only initialized byte buffers (the panic text, a filled `Vec`) are freed.
    let panics =
        std::panic::catch_unwind(|| unsafe { freed_by(|| panic!("in the recorded call")) });
    assert!(panics.is_err() && LOG.get().is_none());
    // SAFETY: only initialized byte buffers (the panic text, a filled `Vec`) are freed.
    let floods = std::panic::catch_unwind(|| unsafe { freed_by(|| drop(vec![1u8; LOG_SIZE])) });
    assert!(floods.is_err() && LOG.get().is_none());
}

/// Parsing a reply with one or two outputs, then wiping the assertion.
#[test]
fn test_reply_leaves_no_secret_behind() {
    for len in [32, 64] {
        for (shared_secret, secret) in shared_secrets() {
            let output = pattern(0x90, len);
            let encrypted = shared_secret.encrypt(&output).unwrap();
            let reply = reply(&encrypted, vec![]);
            // SAFETY: the parser and the assertion hold bytes copied from initialized buffers.
            let (assertion, freed) =
                unsafe { freed_by(|| parse_and_drop(&reply, shared_secret).unwrap()) };
            assert_eq!(outputs(&assertion), output);
            for bytes in [&output, &secret, &encrypted] {
                assert!(!holds(&freed, bytes));
            }
            // SAFETY: the parser and the assertion hold bytes copied from initialized buffers.
            let (wiped, freed) = unsafe {
                freed_by(|| {
                    let mut assertion = assertion;
                    assertion.zeroize();
                    let wiped = outputs(&assertion);
                    drop(assertion);
                    wiped
                })
            };
            assert_eq!(wiped, vec![0; output.len()]);
            assert!(!holds(&freed, &encrypted));
        }
    }
}

/// Every assertion of a request has its own output, encrypted with the same secret.
#[test]
fn test_every_assertion_has_its_output() {
    for len in [32, 64] {
        for (shared_secret, _) in shared_secrets() {
            let expected = [pattern(0x10, len), pattern(0x50, len), pattern(0x90, len)];
            let mut replies = expected.iter().map(|output| {
                let encrypted = shared_secret.encrypt(output).unwrap();
                reply(&encrypted, vec![(5.to_value(), 3.to_value())])
            });
            let mut next = || parse_cbor(&replies.next().unwrap(), Some(&shared_secret), false);
            let first = next().unwrap();
            let assertions = collect_assertions(first, 0, next).unwrap();
            assert_eq!(assertions.iter().map(outputs).collect::<Vec<_>>(), expected);
        }
    }
}

/// A reply refused after its output was decrypted.
#[test]
fn test_refused_reply_leaves_no_secret_behind() {
    for (shared_secret, secret) in shared_secrets() {
        let output = pattern(0x90, 32);
        let encrypted = shared_secret.encrypt(&output).unwrap();
        let not_bytes = vec![(3.to_value(), 1.to_value())];
        let reply = reply(&encrypted, not_bytes);
        // SAFETY: the parser and the assertion hold bytes copied from initialized buffers.
        let (result, freed) =
            unsafe { freed_by(|| parse_and_drop(&reply, shared_secret).is_err()) };
        assert!(result);
        for bytes in [&output, &secret, &encrypted] {
            assert!(!holds(&freed, bytes));
        }
    }
}

/// Every extension that carries a secret is wiped in place.
#[test]
fn test_zeroize_wipes_every_extension() {
    let secret = pattern(0x90, 32);
    let mut assertion = Assertion {
        extensions: vec![
            Extension::LargeBlobKey((None, Some(secret.clone()))),
            Extension::CredBlob((None, Some(secret.clone()))),
        ],
        ..Default::default()
    };
    // SAFETY: the assertion holds copies of `secret`.
    let (_, freed) = unsafe {
        freed_by(|| {
            assertion.zeroize();
            drop(assertion);
        })
    };
    assert!(!holds(&freed, &secret));
}

/// Wiping the args wipes each of their extensions. The key stands in for the salts,
/// which are held in a block that is not recorded.
#[test]
fn test_zeroize_wipes_assertion_args() {
    let secret = pattern(0x90, 32);
    let args = GetAssertionArgsBuilder::new("example.com", b"challenge")
        .extensions(&[
            Extension::HmacSecret(Some([0x55; 32])),
            Extension::LargeBlobKey((None, Some(secret.clone()))),
        ])
        .build();
    // SAFETY: the args hold copies of `secret` and of the strings above.
    let (_, freed) = unsafe { freed_by(|| drop(Zeroizing::new(args))) };
    assert!(!holds(&freed, &secret));
}

/// An assertion that says how many there are, with `auth_data` in it.
fn counted(number_of_credentials: i32, auth_data: &[u8]) -> Assertion {
    Assertion {
        number_of_credentials,
        auth_data: auth_data.to_vec(),
        ..Default::default()
    }
}

/// The assertions a reply announces are asked for, one by one; a count the allow
/// list cannot hold asks for none. A refused count or a failed later assertion
/// wipes those already read.
#[test]
fn test_collected_assertions_are_counted_and_wiped() {
    let secret = pattern(0x90, 32);
    // (numberOfCredentials, allow list size, answers before a failure, asked, all read)
    for (count, allow_list, answers, asked, read) in [
        (1, 1, 9, 0, true),
        (3, 3, 9, 2, true),
        (2, 1, 9, 0, false),
        (i32::MAX, 1, 9, 0, false),
        (-1, 1, 9, 0, false),
        (3, 3, 1, 2, false),
    ] {
        let mut calls = 0;
        let first = counted(count, &secret);
        // SAFETY: the assertions hold copies of `secret`.
        let (result, freed) = unsafe {
            freed_by(|| {
                collect_assertions(first, allow_list, || {
                    calls += 1;
                    if calls > answers {
                        return Err(anyhow::anyhow!("read error"));
                    }
                    Ok(counted(0, &secret))
                })
                .map(Zeroizing::new)
            })
        };
        assert_eq!(
            (calls, result.is_ok()),
            (asked, read),
            "{count} {allow_list}"
        );
        assert_eq!(
            result.map_or(0, |all| all.len()),
            if read { asked + 1 } else { 0 }
        );
        assert!(!holds(&freed, &secret));
    }
}

/// A packet is wiped when dropped, and when its read fails half-way.
#[test]
fn test_read_packet_is_wiped() {
    let data = pattern(1, 64);
    for complete in [true, false] {
        // SAFETY: the packet is made of zeros and filled from `data`.
        let (same, freed) = unsafe {
            freed_by(|| {
                let packet = read_packet(|buf| {
                    buf.copy_from_slice(&data);
                    complete
                });
                packet.is_ok_and(|packet| *packet == data)
            })
        };
        assert_eq!(same, complete);
        assert!(!holds(&freed, &data));
    }
}

/// Agreeing on a shared secret, cloning it and dropping both, for each protocol.
/// The peer computes the ECDH result too, which protocol 2 derives its keys from.
#[test]
fn test_key_agreement_leaves_no_secret_behind() {
    for version in [1, 2] {
        let rng = rand::SystemRandom::new();
        let peer = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng).unwrap();
        let peer_public = peer.compute_public_key().unwrap();
        let peer_cose = P256Key::from_bytes(peer_public.as_ref()).unwrap().to_cose();

        // SAFETY: the keys and secrets are arrays and `Vec`s made of zeros or copied bytes.
        let (shared_secret, freed) =
            unsafe { freed_by(|| PinUvAuthSharedSecret::new(version, &peer_cose).unwrap()) };
        let public = P256Key::from_cose(shared_secret.public_key()).unwrap();
        let public = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, public.bytes());
        let z = crate::crypto::agree_ephemeral(peer, &public, |z| z.to_vec()).unwrap();
        let secret = match &shared_secret {
            PinUvAuthSharedSecret::One(one) => one.secret.to_vec(),
            PinUvAuthSharedSecret::Two(two) => two.secret.to_vec(),
        };
        assert!(!holds(&freed, &z) && !holds(&freed, &secret));

        // SAFETY: the keys and secrets are arrays and `Vec`s made of zeros or copied bytes.
        let (_, freed) = unsafe { freed_by(|| drop((shared_secret.clone(), shared_secret))) };
        assert!(!holds(&freed, &secret));
    }
}

/// Reading a response of one packet and of three, then dropping it.
#[test]
fn test_response_packets_are_wiped() {
    const CBOR: u8 = 0x90; // CTAPHID_CBOR
    for size in [57u8, 150] {
        let data = pattern(1, size);
        // cid(4) cmd(1) bcnt(2) data(57), then cid(4) seq(1) data(59)
        let mut packets = vec![[&[0u8; 7][..], &data[..57]].concat()];
        for chunk in data[57..].chunks(59) {
            let mut packet = [&[0u8; 5][..], chunk].concat();
            packet.resize(64, 0);
            packets.push(packet);
        }
        let mut packets = packets.into_iter().map(Zeroizing::new);
        // SAFETY: the packets and the response hold bytes copied from `data` and zeros.
        let (same, freed) = unsafe {
            freed_by(|| {
                let first = packets.next().unwrap();
                let next = || packets.next().ok_or_else(String::new);
                let response = read_response((CBOR, size.into(), 0), &first, next).unwrap();
                *response == data[1..]
            })
        };
        assert!(same);
        assert!(!holds(&freed, &data) && !holds(&freed, &data[1..]));
    }
}

/// Padding a new PIN and encrypting it, for each protocol.
#[test]
fn test_new_pin_is_wiped() {
    let pin = "0123456789abcdefghijklmnopqrstuv";
    for (shared_secret, _) in shared_secrets() {
        // SAFETY: the buffers are made of zeros and bytes copied from `pin`.
        let (encrypted, freed) = unsafe {
            freed_by(|| {
                let padded = padding_pin_64(pin).unwrap();
                shared_secret.encrypt(&padded).unwrap()
            })
        };
        let padded = shared_secret.decrypt(&encrypted).unwrap();
        assert_eq!(padded[..32], *pin.as_bytes());
        assert!(!holds(&freed, pin.as_bytes()));
    }
}

/// Joining one or two salts and encrypting them, for each protocol.
#[test]
fn test_salts_are_wiped() {
    let salts = pattern(0x90, 64);
    let salt1: [u8; 32] = salts[..32].try_into().unwrap();
    let salt2: [u8; 32] = salts[32..].try_into().unwrap();
    for (second, len) in [(None, 32), (Some(&salt2), 64)] {
        for (shared_secret, _) in shared_secrets() {
            // SAFETY: the buffers hold bytes copied from the salts, or zeros.
            let (encrypted, freed) =
                unsafe { freed_by(|| shared_secret.encrypt(&join_salts(&salt1, second)).unwrap()) };
            assert_eq!(*shared_secret.decrypt(&encrypted).unwrap(), salts[..len]);
            assert!(!holds(&freed, &salts));
        }
    }
}

/// Decrypting a PIN token, making a request with it, cloning it and dropping both.
#[test]
fn test_pin_token_is_wiped() {
    let key = pattern(0x90, 32);
    for (version, (shared_secret, _)) in (1..).zip(shared_secrets()) {
        let encrypted = shared_secret.encrypt(&key).unwrap();
        // SAFETY: the token and the request are made of initialized bytes.
        let (same, freed) = unsafe {
            freed_by(|| {
                let token = shared_secret.decrypt_token(&encrypted).unwrap();
                credential_management_command::create_payload(
                    Some(&token),
                    SubCommand::EnumerateRPsBegin,
                    false,
                    version,
                )
                .unwrap();
                token.clone().key == key
            })
        };
        assert!(same);
        assert!(!holds(&freed, &key));
    }
}

/// Parsing a `makeCredential` reply with a `largeBlobKey`, then wiping the
/// attestation; and a reply refused after the key was read.
#[test]
fn test_make_credential_wipes_large_blob_key() {
    let key = pattern(0x90, 32);
    for refused in [false, true] {
        let mut map = vec![(5.to_value(), key.to_value())];
        if refused {
            map.push((1.to_value(), 1.to_value())); // fmt is not a text
        }
        let reply = cbor(map);
        // SAFETY: the parser and the attestation hold bytes copied from `reply`.
        let (result, freed) =
            unsafe { freed_by(|| make_credential_response::parse_cbor(&reply, false)) };
        assert!(!holds(&freed, &key));
        assert_eq!(result.is_err(), refused);
        let Ok(mut attestation) = result else {
            continue;
        };
        assert!(matches!(
            &attestation.extensions[..],
            [Mext::LargeBlobKey((None, Some(bytes)))] if *bytes == key
        ));
        // SAFETY: the attestation holds bytes copied from `reply`.
        let (_, freed) = unsafe {
            freed_by(|| {
                attestation.zeroize();
                drop(attestation);
            })
        };
        assert!(!holds(&freed, &key));
    }
}

/// Every `makeCredential` extension that carries a secret is wiped in place.
#[test]
fn test_zeroize_wipes_every_make_credential_extension() {
    let secret = pattern(0x90, 32);
    for mut extension in [
        Mext::CredBlob((Some(secret.clone()), None)),
        Mext::LargeBlobKey((None, Some(secret.clone()))),
    ] {
        // SAFETY: the extension holds a copy of `secret`.
        let (_, freed) = unsafe {
            freed_by(|| {
                extension.zeroize();
                drop(extension);
            })
        };
        assert!(!holds(&freed, &secret));
    }
}

/// Enumerating credentials that carry a `largeBlobKey`, then wiping them; and an
/// enumeration that ends early: on a refused count, a failed read or a bad reply.
#[test]
fn test_credential_management_wipes_large_blob_key() {
    let key = pattern(0x90, 32);
    let reply = |total: i32| {
        cbor(vec![
            (9.to_value(), total.to_value()),
            (11.to_value(), key.to_value()),
        ])
    };
    let bad = cbor(vec![
        (11.to_value(), key.to_value()),
        (4.to_value(), 1.to_value()), // rpIDHash is not a byte string
    ]);
    for (first, later, read) in [
        (reply(3), vec![reply(0), reply(0)], Some(3)),
        (reply(3), vec![reply(0)], None),
        (reply(3), vec![reply(0), bad], None),
        (reply(i32::MAX), vec![], None),
    ] {
        let mut later = later.iter();
        // SAFETY: the parser and the credentials hold bytes copied from the replies.
        let (credentials, freed) = unsafe {
            freed_by(|| {
                let first = credential_management_response::parse_cbor(&first, false).unwrap();
                collect_credentials(first, || {
                    let reply = later.next().ok_or_else(|| anyhow::anyhow!("read error"))?;
                    credential_management_response::parse_cbor(reply, false)
                })
                .ok()
            })
        };
        assert!(!holds(&freed, &key));
        assert_eq!(credentials.as_ref().map(Vec::len), read);
        assert!(credentials
            .iter()
            .flatten()
            .all(|c| c.large_blob_key == key));
        // SAFETY: the credentials hold bytes copied from the replies.
        let (_, freed) = unsafe { freed_by(|| drop(credentials.map(Zeroizing::new))) };
        assert!(!holds(&freed, &key));
    }
}
