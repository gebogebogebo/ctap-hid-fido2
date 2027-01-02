## Version
### Ver 4.0.0
**Highlight: response to NIST's new transition timelines.** On December 30, 2026, NIST [deprecated elliptic-curve cryptography on curves smaller than 384 bits](https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition), including P-256 and Ed25519. After December 31, 2027, these curves are disallowed, except for verifying signatures and recomputing keys for information that is already protected. This release therefore adds ES384 (P-384) and requests it first by default. P-384 is an interim step: NIST will deprecate it after December 31, 2028. This library does not support post-quantum signatures yet.

- Addressed [issue #170](https://github.com/gebogebogebo/ctap-hid-fido2/issues/170).
  - Added ES384 (ECDSA with P-384 and SHA-384): `CredentialSupportedKeyType::Ecdsa384` and `PublicKeyType::Ecdsa384`.
  - **Breaking change: new default.** If `key_type()` is not called, ES384 is requested first and then ES256. It used to be ES256 only. This also applies to `make_credential()`, `make_credential_rk()` and `make_credential_with_extensions()`, which have no argument for the key type. An authenticator that supports ES384 now creates an ES384 credential, so check that your server can verify ES384 and can store a 97-byte public key (65 bytes for ES256). Existing credentials are not affected. To keep the previous behavior, call `.key_type(CredentialSupportedKeyType::Ecdsa256)`.
  - **Breaking change: enums.** `CredentialSupportedKeyType` and `PublicKeyType` are now `#[non_exhaustive]`. A `match` on them needs a `_` arm.
  - `PublicKey::key_type` now depends on the curve too. A key on a curve that the library does not support is `Unknown`. It used to be reported as `Ecdsa256` or `Ed25519`.
  - Fixed `PublicKey::pem`. The PEM of an Ed25519 key had the header of a P-256 key, and the Base64 padding was missing, so OpenSSL could not read the PEM of a P-256 key. The PEM of an `Unknown` key is now empty.
  - `verify_attestation()` also accepts an attestation signed with ES384.
- The `Display` output of `Attestation` now has a `key_type` line, for example `Ecdsa384`.
- `verify_attestation()` returns `is_success: false` instead of panicking when the attestation has no certificate or a broken one.
- Addressed [issue #172](https://github.com/gebogebogebo/ctap-hid-fido2/issues/172).
  - Dependency Updates.
  - Ran `cargo audit`: no advisories in the dependency tree.
- Addressed [issue #165](https://github.com/gebogebogebo/ctap-hid-fido2/issues/165).
  - **Breaking change: internal items are private.** The 40 functions, methods and types deprecated in 3.8.0 can no longer be used from another crate. If your code compiles with 3.8.0 without deprecation warnings, this does not affect it. Otherwise:

    | Used until 3.8.0 | In 4.0.0 |
    |---|---|
    | `FidoKeyHid::set_new_pin_cmd` | `FidoKeyHid::set_new_pin` |
    | `FidoKeyHid::change_pin_cmd` | `FidoKeyHid::change_pin` |
    | `bio::TemplateInfo::new` | A struct literal: `TemplateInfo { template_id, template_friendly_name }` |
    | `PublicKey::new` | `PublicKey::with_der`, if you have the key as bytes instead of CBOR |
    | `create_payload*`, `parse_cbor*` and the types they use | `FidoKeyHid` methods such as `make_credential_with_args` and `get_assertion_with_args`, which build the request and parse the reply |
    | The other items | No replacement. If your code needs one of them, please open an issue |

  - The modules that only held these items are private too: `fidokey::common`, and the `*_command` and `*_response` modules. So are `util_ciborium` and `fidokey::authenticator_config`, which had no public items.
  - **Breaking change:** removed `get_assertion_with_extensios()`, the misspelled method deprecated in 3.6.0. Use `get_assertion_with_extensions()`. The arguments and the result are the same.
- Addressed [issue #169](https://github.com/gebogebogebo/ctap-hid-fido2/issues/169).
  - Fixed the missing `hmac-secret` output in the second and later assertions. When an authenticator holds several discoverable credentials for the same RP and `hmac-secret` is requested without a credential ID, every `Assertion` now contains its own output. Only the first one did.
  - Some older authenticators, such as the Security Key by Yubico (`1050:0120`), send the output of the first credential again with the later assertions. That output is wrong for them, so it is left out, and those assertions have no `hmac-secret` output, as before. To get it, call `get_assertion_with_args()` with the ID of that credential alone.
- Addressed [issue #176](https://github.com/gebogebogebo/ctap-hid-fido2/issues/176).
  - With `enable_log: true`, the library prints a line for each member or extension of an authenticator reply that it does not know, for example `- unknown member in getPinRetries response: 0x04`. The value is not in that line. With `enable_log: false`, nothing is printed, as in 3.8.0.

### Ver 3.8.0
- Addressed [issue #163](https://github.com/gebogebogebo/ctap-hid-fido2/issues/163).
  - Deprecated 40 functions, methods and types that are only meant for internal CTAP processing. They will be private in 4.0.0. Code that uses them still compiles, with a deprecation warning. If your code needs one of them, please open an issue before 4.0.0.
    - Response parsers: `make_credential_response::parse_cbor`, `get_assertion_response::parse_cbor` and `pin::parse_cbor_client_pin_get_*`.
    - Payload builders: `create_payload*` in the `*_command` modules and in `pin`, and `common::to_payload`.
    - Types used only by these functions: `make_credential_command::Params`, `get_assertion_command::Params`, `credential_management_command::SubCommand`, `pin::SubCommand`, `pin::Pin` and `bio::BioCmd`.
    - Methods that read a CBOR value: `PublicKey::new`, and the `get_*` methods of `PublicKeyCredentialDescriptor`, `PublicKeyCredentialRpEntity` and `PublicKeyCredentialUserEntity`.
    - `FidoKeyHid::set_new_pin_cmd` and `FidoKeyHid::change_pin_cmd`: use `set_new_pin` and `change_pin`.
    - `FidoKeyHid::create_pin_auth`, `FidoKeyHid::get_authenticator_key_agreement`, `bio::TemplateInfo::new` and `util::print_typename`.
- Addressed [pull request #162](https://github.com/gebogebogebo/ctap-hid-fido2/pull/162). Thanks to [@stultusmundi](https://github.com/stultusmundi).
  - The library no longer prints a line when an authenticator reply contains a member or an extension it does not know. It used to print even when `enable_log` was `false`. The parsed results are the same, and `enable_log: true` still prints every complete reply as hex.

### Ver 3.7.0
- **Compatibility notes.** `cargo update` picks up this release from any 3.x requirement. The following code needs a change to compile:
  - Code that builds a `Credential` with a struct literal: it has the new field `large_blob_key`.
  - Code that calls the payload functions directly: `large_blobs_command::create_payload` is replaced by `create_payload_get` / `create_payload_set`, `get_assertion_command::create_payload` borrows its `hmac_ext` argument, and `credential_management_command::create_payload` borrows its `pin_token` argument.
  - Code that moves `key` out of the `PinToken` returned by `get_pin_token()` or `get_pinuv_auth_token_with_permission()`: `PinToken` now wipes its key when dropped. Use `key.clone()`, and wipe the copy after use.
- `{:?}` on a `Credential` now prints `large_blob_key`, which is a secret. Do not write it to logs.
- Addressed [pull request #150](https://github.com/gebogebogebo/ctap-hid-fido2/pull/150).
  - `get_large_blob()` reads the whole large-blob array in fragments. It used to read only the first 1024 bytes.
  - `write_large_blob()` writes in fragments, and returns an error before writing anything if the data does not fit in the authenticator.
  - Added `LargeBlobData::is_hash_valid()`, which tells whether the stored data is intact.
  - Added `large_blob_key` to `Credential`, so credential management returns the largeBlobKey.
- Addressed [pull request #152](https://github.com/gebogebogebo/ctap-hid-fido2/pull/152). Thanks to [@ice-zeus](https://github.com/ice-zeus).
  - The decrypted `hmac-secret` output, the shared secrets, the HID packets read and the parsed responses that hold secrets are wiped from the library's heap buffers after use.
  - `Assertion` and its `Extension` implement `Zeroize`, so an application can wipe the secrets it receives.
  - An invalid `numberOfCredentials` from the authenticator is now an error.
- Addressed [issue #153](https://github.com/gebogebogebo/ctap-hid-fido2/issues/153).
  - The PIN, PIN token, largeBlobKey and `hmac-secret` salts are also wiped from the library's heap buffers after use.
  - `Attestation`, its `Extension` and `Credential` implement `Zeroize`.
- Addressed [issue #154](https://github.com/gebogebogebo/ctap-hid-fido2/issues/154). The following cases used to panic or loop for a very long time and now return `Err`:
  - A truncated authData, a credential ID length larger than the data, or a missing response packet.
  - A PIN longer than 63 bytes. It is refused before anything is sent to the authenticator.
  - A credential or RP count above 1024.
- Addressed [issue #157](https://github.com/gebogebogebo/ctap-hid-fido2/issues/157).
  - `get_assertion_with_extensions()` no longer leaves an unwiped copy of the `hmac-secret` salts behind.
  - `GetAssertionArgs` implements `Zeroize`, so an application that builds it can wipe the salts in it.
- `get_info_u2f()` returns `Err` instead of panicking when the U2F version is not valid UTF-8.
- Dependencies: added `zeroize` and removed `byteorder`.

### Ver 3.6.1
- Addressed [issue #147](https://github.com/gebogebogebo/ctap-hid-fido2/issues/147).
- Addressed [pull request #148](https://github.com/gebogebogebo/ctap-hid-fido2/pull/148).
  - Hardened response parsing against malformed data from a faulty or malicious authenticator. The following cases used to panic and now return `Err`:
    - A COSE key-agreement public key whose x / y coordinates are not 32 bytes.
    - An encrypted response (e.g. the PIN token or `hmac-secret` output) whose length is not a multiple of 16 bytes or exceeds 4096 bytes.
    - A CTAPHID response whose byte count (BCNT) is larger than the data actually received, or a U2F response too short to contain the status word.
    - A `largeBlobs` response shorter than its 16-byte hash.
  - Valid responses are handled as before, and the public API does not change.
  - example: [ctapcli](examples/ctapcli/main.rs)
    - `pin` (new / change) no longer echoes the PIN while typing when stdin is a terminal. Piped input is still read from stdin.
    - `cred` escapes control characters in the RP and user names returned by the authenticator, so they cannot inject terminal escape sequences.
- Ran `cargo audit`: no advisories in the dependency tree.
- Dependency Updates.

### Ver 3.6.0
- The minimum supported Rust version (MSRV) is now **1.89** (was 1.88), because `aes` 0.9.3 requires rustc 1.89. Since an MSRV bump is a minor-level change, this release is 3.6.0 instead of 3.5.14.
- Addressed [issue #141](https://github.com/gebogebogebo/ctap-hid-fido2/issues/141).
- Addressed [pull request #144](https://github.com/gebogebogebo/ctap-hid-fido2/pull/144).
  - Fixed the typo in `get_assertion_with_extensios()`: it is renamed to `get_assertion_with_extensions()`. The misspelled method is kept as a `#[deprecated]` wrapper for backward compatibility and will be removed in a future release.
- Addressed [pull request #145](https://github.com/gebogebogebo/ctap-hid-fido2/pull/145).
  - Resolved all `cargo clippy` warnings in the examples.
- CI: `actions/checkout` updated to v4, the build now uses `cargo build --all-targets`, and `cargo test --lib` is run on macOS, Ubuntu and Windows.
- Dependency Updates.

### Ver 3.5.13
- Addressed [issue #136](https://github.com/gebogebogebo/ctap-hid-fido2/issues/136).
- Addressed [pull request #137](https://github.com/gebogebogebo/ctap-hid-fido2/pull/137).
  - Added support for YubiKey firmware 5.8. `get_info()` against a 5.8 key used to log several `parse_cbor_member - unknown info` lines and silently drop the values; the following `authenticatorGetInfo` response members are now parsed and exposed on `Info`: `certifications` (0x13), `vendorPrototypeConfigCommands` (0x15), `uvCountSinceLastPinEntry` (0x17), `longTouchForReset` (0x18), `encIdentifier` (0x19), `transportsForReset` (0x1A), `pinComplexityPolicy` (0x1B), `pinComplexityPolicyURL` (0x1C), `maxPINLength` (0x1D), `encCredStoreState` (0x1E), `authenticatorConfigCommands` (0x1F).
  - `get_info()` is now tolerant of malformed values in these newer members: a member with a mismatched type or an out-of-range integer is skipped (left at its default) instead of failing the whole `authenticatorGetInfo` parse.
- Addressed [issue #138](https://github.com/gebogebogebo/ctap-hid-fido2/issues/138).
- Addressed [pull request #139](https://github.com/gebogebogebo/ctap-hid-fido2/pull/139).
  - Fixed the keep-alive user-presence message (e.g. "Touch the sensor on the authenticator") being shown for every `CTAPHID_KEEPALIVE` packet regardless of its status byte. It is now only shown when the status indicates `up-needed` (2); a `processing` (1) keep-alive no longer prints a misleading touch prompt for commands such as `authenticatorGetInfo`. Unknown status values still show the message, so an authenticator that does need a touch never leaves the user without a prompt.
  - The `CTAPHID_KEEPALIVE` status is now logged when `enable_log` is `true`.
  - example: [ctapcli](examples/ctapcli/main.rs) — added the `--enable-log` CLI flag.
- Dependency Updates.

### Ver 3.5.12
- Addressed [issue #126](https://github.com/gebogebogebo/ctap-hid-fido2/issues/126).
- Addressed [pull request #133](https://github.com/gebogebogebo/ctap-hid-fido2/pull/133).
  - Fixed `non_discoverable_credentials` (make_credential / get_assertion) failing under [PIN/UV Auth Protocol Two](https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html#pinProto2): `pinUvAuthParam` was always truncated to 16 bytes regardless of the negotiated protocol; Protocol Two now correctly returns the full 32-byte HMAC-SHA-256 output.
  - Fixed the same truncation bug in bio enrollment, credential management, large blobs, and authenticator config commands.
  - Fixed the `hmac-secret` extension to be PIN/UV Auth Protocol-aware (it previously always used Protocol One's shared-secret derivation/truncation regardless of the negotiated protocol).
  - Centralized PIN/UV Auth Protocol version validation and shared-secret handling into a single module, removing duplicated per-protocol branching across the PIN, bio enrollment, credential management, large blobs, and authenticator config code paths.
  - example: [test-with-pin-non-rk](examples/test-with-pin-non-rk/main.rs) / [test-with-pin-rk](examples/test-with-pin-rk/main.rs) now exercise both PIN/UV Auth Protocol One and Two.
- Dependency Updates.

### Ver 3.5.11
- Addressed [issue #127](https://github.com/gebogebogebo/ctap-hid-fido2/issues/127).
- Addressed [pull request #128](https://github.com/gebogebogebo/ctap-hid-fido2/pull/128).
  - Added `keep_alive_msg_to_stderr` to `Cfg` / `FidoKeyHid` (default: `false`). When `true`, the keep-alive user-presence message (e.g. "Touch the sensor on the authenticator") is printed to **stderr** instead of stdout.
  - Added `Cfg::with_keep_alive_msg_to_stderr()`.
  - example: [reg-auth](examples/reg-auth/main.rs) — CLI flags `--enable-log` and `--keep-alive-msg-to-stderr`.
- Addressed [pull request #130](https://github.com/gebogebogebo/ctap-hid-fido2/pull/130).
  - `ctaphid`: gate `CTAPHID_ERROR` and unknown-status `println!` output behind `enable_log` (consistent with other debug logs).
- Dependency Updates.

### Ver 3.5.10
- Addressed [issue #115](https://github.com/gebogebogebo/ctap-hid-fido2/issues/115).
- Addressed [pull request #117](https://github.com/gebogebogebo/ctap-hid-fido2/pull/117).
- Dependency Updates.

### Ver 3.5.9
- Optional crypto backends are now available: ring (default), aws-lc-rs, or fips (aws-lc-rs in FIPS mode).
  - See ReadMe: Cargo features (crypto backend) for details.
- Dependency Updates.

### Ver 3.5.8
- [PIN/UV Auth Protocol Two](https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html#pinProto2) is now supported.
  - example: [with PIN/UV Auth Protocol Two](https://github.com/gebogebogebo/ctap-hid-fido2/blob/ad3f21c763adeb4ee98fc607f5987f76572b6a41/examples/test-with-pin-non-rk/main.rs#L257-L320)

### Ver 3.5.7

- Support for the optional salt.
  - example: [with HMAC Secret Extension (use optional salt)](https://github.com/gebogebogebo/ctap-hid-fido2/blob/769d2770ac4a1796ce018e3aa0d50c06f9db15f7/examples/test-with-pin-non-rk/main.rs#L431-L512)

### Ver 3.5.6

- Bugfix.
- Dependency Updates.

### Ver 3.5.5

- Minor updates.

### Ver 3.5.4

- Changed the management method of CID (Channel identifier).
- Dependency Updates.

### Ver 3.5.3

- Dependency Updates.
- Changed from serde_cbor to ciborium.

### Ver 3.5.2

- Dependency Updates.

### Ver 3.5.1

- Dependency Updates.

### Ver 3.5.0

- Specify multiple key_types in MakeCredentialArgsBuilder.
- ED25519 support.
- update dependencies → base64, x509-parser, hidapi, clap, env_logger
- remove dependencies → serde_json, ihex, base64-url

### Ver 3.4.2

- update dependencies → aes, cbc, x509-parser, rpassword
- remove dependencies → block-modes

### Ver 3.4.1

- Bug fix

### Ver 3.4.0

- Update `MakeCredentialArgs` 
  - change `rkparam` → `user_entity`
  - add `resident_key`
  - examples → [discoverable credentials/resident-key](https://github.com/gebogebogebo/ctap-hid-fido2/blob/5c8a4c8e9517bf305b41589ddc0343ea3a9ae994/examples/test-with-pin-rk/main.rs#L53-L118)

### Ver 3.3.1

- Implement `Authenticator Confi`g - `force_change_pin()`. → [Authenticator Config(CTAP 2.1)](README_Authenticator_Config.md)

### Ver 3.3.0

- Implement `Credential Blob Extension`. → [Register and Authenticate Examples](README_Register_and_Authenticate.md)
### Ver 3.2.0
- Implement `Authenticator Config` - `set_min_pin_length()`. → [Authenticator Config(CTAP 2.1)](README_Authenticator_Config.md)
- Implement `Set Min Pin Length Extension`. → [Register and Authenticate Examples](README_Register_and_Authenticate.md)
- Implement `Large Blob` → [Large Blob(CTAP 2.1)](README_Large_Blob.md)
### Ver 3.1.0
- Implement `Authenticator Config` - `toggle_always_uv()`. → [Authenticator Config(CTAP 2.1)](README_Authenticator_Config.md)
- add cli tool [ctapcli](README_ctapcli.md)
### Ver 3.0.0
- The usage has changed from Ver2. → [How to Use](#how-to-use).