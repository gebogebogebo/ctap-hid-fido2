use anyhow::Result;
use colored::Colorize;
use log::{debug, log_enabled, Level};
use std::cell::RefCell;

// Test Results Counter
thread_local! {
    static TEST_RESULTS: RefCell<TestResults> = RefCell::new(TestResults::new());
}

struct TestResults {
    total: usize,
    success: usize,
    failure: usize,
}

impl TestResults {
    fn new() -> Self {
        Self {
            total: 0,
            success: 0,
            failure: 0,
        }
    }

    fn add_test_result(&mut self, success: bool) {
        self.total += 1;
        if success {
            self.success += 1;
        } else {
            self.failure += 1;
        }
    }
}

fn print_test_summary() {
    TEST_RESULTS.with(|results| {
        let results = results.borrow();
        println!();
        print_section("===== Test Summary =====");
        println!("Total Tests:   {}", results.total);
        println!(
            "Success Tests: {}",
            results.success.to_string().green().bold()
        );
        println!(
            "Failed Tests:  {}",
            results.failure.to_string().red().bold()
        );
    });
}

// Helper functions: For colored output
fn print_section(message: &str) {
    println!("{}", message.blue().bold());
}

fn print_step(message: &str) {
    println!("{}", message.cyan());
}

fn print_success(message: &str) {
    println!("{}", message.green());
    if message.contains("Verify") {
        TEST_RESULTS.with(|results| {
            results.borrow_mut().add_test_result(true);
        });
    }
}

fn print_error(message: &str) {
    println!("{}", message.red().bold());
    if message.contains("Verify") {
        TEST_RESULTS.with(|results| {
            results.borrow_mut().add_test_result(false);
        });
    }
}

fn print_error_with_count(message: &str, count_as_failure: bool) {
    println!("{}", message.red().bold());
    if message.contains("Verify") || count_as_failure {
        TEST_RESULTS.with(|results| {
            results.borrow_mut().add_test_result(false);
        });
    }
}

fn print_info(message: &str) {
    println!("{}", message.yellow());
}

use ctap_hid_fido2::public_key::PublicKeyType;
use ctap_hid_fido2::public_key_credential_user_entity::PublicKeyCredentialUserEntity;
use ctap_hid_fido2::str_buf::StrBuf;
use ctap_hid_fido2::{
    fidokey::{
        credential_management::credential_management_params::CredentialProtectionPolicy,
        get_info::InfoOption, AssertionExtension as Gext, CredentialExtension as Mext,
        CredentialSupportedKeyType, GetAssertionArgsBuilder, MakeCredentialArgsBuilder,
    },
    get_fidokey_devices, util, verifier, Cfg, FidoKeyHid, FidoKeyHidFactory,
};

fn main() -> Result<()> {
    env_logger::init();
    print_section("----- test-with-pin-rk start -----");
    let mut cfg = Cfg::init();
    if log_enabled!(Level::Debug) {
        cfg.enable_log = true;
    }

    let pin = "1234";

    if get_fidokey_devices().is_empty() {
        print_error("Could not find any devices to test resident key creation with pin on!");

        // This should be an error
        return Ok(());
    }

    let mut device = FidoKeyHidFactory::create(&cfg)?;

    for pin_protocol_version in [1u8, 2u8] {
        print_section(&format!(
            "===== PIN/UV Auth Protocol {} =====",
            pin_protocol_version
        ));

        if pin_protocol_version == 2 {
            if !device.set_pin_uv_auth_protocol_two()? {
                print_info("pin_protocol_two not supported, skipping.");
                println!();
                continue;
            }
        } else {
            device.pin_protocol_version = 1;
        }

        //
        // Builder Pattern Sample
        //
        discoverable_credentials(&device, "test-rk.com", pin)
            .unwrap_or_else(|err| print_error_with_count(&format!("Error => {}\n", err), true));

        for (key_type, created, alg) in [
            (
                CredentialSupportedKeyType::Ecdsa256,
                PublicKeyType::Ecdsa256,
                "-7",
            ),
            (
                CredentialSupportedKeyType::Ed25519,
                PublicKeyType::Ed25519,
                "-8",
            ),
            (
                CredentialSupportedKeyType::Ecdsa384,
                PublicKeyType::Ecdsa384,
                "-35",
            ),
        ] {
            with_key_type(&device, "test-rk.com", pin, key_type, created, alg)
                .unwrap_or_else(|err| print_error_with_count(&format!("Error => {}\n", err), true));
        }

        with_cred_blob_ex(&device, "test-rk-2.com", pin)
            .unwrap_or_else(|err| print_error_with_count(&format!("Error => {}\n", err), true));

        with_large_blob_key(&device, "test-rk-large-blob-key.com", pin)
            .unwrap_or_else(|err| print_error_with_count(&format!("Error => {}\n", err), true));

        with_hmac_secret_for_two_users(&device, "test-rk-hmac.com", pin)
            .unwrap_or_else(|err| print_error_with_count(&format!("Error => {}\n", err), true));

        //
        // Legacy Pattern Sample
        //
        legacy_discoverable_credentials(&device, "test-rk-legacy.com", pin)
            .unwrap_or_else(|err| print_error_with_count(&format!("Error => {}\n", err), true));
    }

    print_test_summary();
    print_section("----- test-with-pin-rk end -----");
    Ok(())
}

fn discoverable_credentials(device: &FidoKeyHid, rpid: &str, pin: &str) -> Result<()> {
    print_section("----- discoverable_credentials -----");

    print_step("- Register");
    let challenge = verifier::create_challenge();
    let user_entity =
        PublicKeyCredentialUserEntity::new(Some(b"1111"), Some("gebo"), Some("GEBO GEBO"));

    let mut strbuf = StrBuf::new(20);
    print_info(
        strbuf
            .append("- rpid", &rpid)
            .appenh("- challenge", &challenge)
            .append("- user_entity", &user_entity)
            .build(),
    );

    let make_credential_args = MakeCredentialArgsBuilder::new(rpid, &challenge)
        .pin(pin)
        .user_entity(&user_entity)
        .resident_key()
        .build();

    let attestation = device.make_credential_with_args(&make_credential_args)?;
    print_success("-- Register Success");
    print_info(&format!(
        "-- Created key type: {:?}",
        attestation.credential_publickey.key_type
    ));
    debug!("Attestation");
    debug!("{}", attestation);

    print_step("-- Verify Attestation");
    let verify_result = verifier::verify_attestation(rpid, &challenge, &attestation);
    if verify_result.is_success {
        print_success("-- Verify Attestation Success");
    } else {
        print_error("-- ! Verify Attestation Failed");
    }

    print_step("- Authenticate");
    let challenge = verifier::create_challenge();
    let get_assertion_args = GetAssertionArgsBuilder::new(rpid, &challenge)
        .pin(pin)
        .build();

    let assertions = device.get_assertion_with_args(&get_assertion_args)?;
    print_success("-- Authenticate Success");
    print_info(&format!("-- Assertion Num = {:?}", assertions.len()));
    for assertion in &assertions {
        debug!("- assertion = {}", assertion);
        print_info(&format!("- user = {}", assertion.user));
    }

    print_step("-- Verify Assertion");
    let is_success = verifier::verify_assertion(
        rpid,
        &verify_result.credential_public_key,
        &challenge,
        &assertions[0],
    );
    if is_success {
        print_success("-- Verify Assertion Success");
    } else {
        print_error("-- ! Verify Assertion Failed");
    }

    println!();

    Ok(())
}

/// `created` and `alg` are the type of the public key and the COSE algorithm for `key_type`.
fn with_key_type(
    device: &FidoKeyHid,
    rpid: &str,
    pin: &str,
    key_type: CredentialSupportedKeyType,
    created: PublicKeyType,
    alg: &str,
) -> Result<()> {
    print_section(&format!("----- with_key_type ({:?}) -----", key_type));

    print_step("- Register");
    let challenge = verifier::create_challenge();
    // The RP and the user are the same as in discoverable_credentials, so each credential
    // overwrites the previous one. No new slot is needed, even if the key storage is full.
    let user_entity =
        PublicKeyCredentialUserEntity::new(Some(b"1111"), Some("gebo"), Some("GEBO GEBO"));

    let make_credential_args = MakeCredentialArgsBuilder::new(rpid, &challenge)
        .pin(pin)
        .user_entity(&user_entity)
        .resident_key()
        .key_type(key_type)
        .build();

    let attestation = match device.make_credential_with_args(&make_credential_args) {
        Ok(attestation) => attestation,
        Err(err) => {
            // Some authenticators do not list their algorithms, so the reply to the request is
            // what tells whether the key type is supported. An error for a listed one is a failure.
            let alg = ("alg".to_string(), alg.to_string());
            if err.to_string().contains("CTAP2_ERR_UNSUPPORTED_ALGORITHM")
                && !device.get_info()?.algorithms.contains(&alg)
            {
                print_info(&format!("{:?} not supported, skipping test.", key_type));
                println!();
                return Ok(());
            }
            return Err(err);
        }
    };
    print_success("-- Register Success");
    print_info(&format!(
        "-- Created key type: {:?}",
        attestation.credential_publickey.key_type
    ));
    debug!("Attestation");
    debug!("{}", attestation);

    if attestation.credential_publickey.key_type == created {
        print_success("-- Verify Key Type Success");
    } else {
        print_error("-- ! Verify Key Type Failed");
    }

    print_step("-- Verify Attestation");
    let verify_result = verifier::verify_attestation(rpid, &challenge, &attestation);
    if verify_result.is_success {
        print_success("-- Verify Attestation Success");
    } else {
        print_error("-- ! Verify Attestation Failed");
    }

    print_step("- Authenticate");
    let challenge = verifier::create_challenge();
    let get_assertion_args = GetAssertionArgsBuilder::new(rpid, &challenge)
        .pin(pin)
        .build();

    let assertions = device.get_assertion_with_args(&get_assertion_args)?;
    print_success("-- Authenticate Success");
    print_info(&format!("-- Assertion Num = {:?}", assertions.len()));
    for assertion in &assertions {
        debug!("- assertion = {}", assertion);
        print_info(&format!("- user = {}", assertion.user));
    }

    print_step("-- Verify Assertion");
    let is_success = verifier::verify_assertion(
        rpid,
        &verify_result.credential_public_key,
        &challenge,
        &assertions[0],
    );
    if is_success {
        print_success("-- Verify Assertion Success");
    } else {
        print_error("-- ! Verify Assertion Failed");
    }

    println!();

    Ok(())
}

fn with_cred_blob_ex(device: &FidoKeyHid, rpid: &str, pin: &str) -> Result<()> {
    print_section("----- with cred blob extension -----");

    print_step("- Register");
    let challenge = verifier::create_challenge();
    let user_entity = PublicKeyCredentialUserEntity::new(
        Some(b"9999"),
        Some("cred blob ex"),
        Some("CRED BLOB EXTENSION"),
    );
    let protect = Mext::CredProtect(Some(CredentialProtectionPolicy::UserVerificationRequired));
    let blob = Mext::CredBlob((Some("this is test".as_bytes().to_vec()), None));

    let mut strbuf = StrBuf::new(20);
    print_info(
        strbuf
            .append("- rpid", &rpid)
            .appenh("- challenge", &challenge)
            .append("- user_entity", &user_entity)
            .build(),
    );

    let make_credential_args = MakeCredentialArgsBuilder::new(rpid, &challenge)
        .pin(pin)
        .user_entity(&user_entity)
        .resident_key()
        .extensions(&[protect, blob])
        .build();

    let attestation = device.make_credential_with_args(&make_credential_args)?;
    print_success("-- Register Success");
    print_info(&format!(
        "-- Created key type: {:?}",
        attestation.credential_publickey.key_type
    ));
    let find = attestation
        .extensions
        .iter()
        .find(|it| matches!(it, Mext::CredProtect(_)));

    if let Some(Mext::CredProtect(cred_protect)) = find {
        print_info(&format!("--- Cred Protect = {:?}", cred_protect.unwrap()));
    } else {
        print_error("--- Cred Protect Not Found");
    }

    let find = attestation
        .extensions
        .iter()
        .find(|it| matches!(it, Mext::CredBlob((_, _))));

    if let Some(Mext::CredBlob((_, is_cred_blob))) = find {
        print_info(&format!("--- Cred Blob = {:?}", is_cred_blob.unwrap()));
    } else {
        print_error("--- Cred Blob Not Found");
    }
    debug!("Attestation");
    debug!("{}", attestation);

    print_step("-- Verify Attestation");
    let verify_result = verifier::verify_attestation(rpid, &challenge, &attestation);
    if verify_result.is_success {
        print_success("-- Verify Attestation Success");
    } else {
        print_error("-- ! Verify Attestation Failed");
    }

    print_step("- Authenticate");
    let challenge = verifier::create_challenge();
    let ext = Gext::CredBlob((Some(true), None));
    let get_assertion_args = GetAssertionArgsBuilder::new(rpid, &challenge)
        .pin(pin)
        .extensions(&[ext])
        .build();

    let assertions = device.get_assertion_with_args(&get_assertion_args)?;
    print_success("-- Authenticate Success");

    let find = assertions[0]
        .extensions
        .iter()
        .find(|it| matches!(it, Gext::CredBlob((_, _))));
    if let Some(Gext::CredBlob((_, cred_blob))) = find {
        let val = cred_blob.clone().unwrap();
        print_info(&format!(
            "--- Cred Blob = {}",
            String::from_utf8(val).unwrap()
        ));
    } else {
        print_error("--- Cred Blob Not Found");
    }

    print_info(&format!("-- Assertion Num = {:?}", assertions.len()));
    for assertion in &assertions {
        debug!("- assertion = {}", assertion);
        print_info(&format!("- user = {}", assertion.user));
    }

    print_step("-- Verify Assertion");
    let is_success = verifier::verify_assertion(
        rpid,
        &verify_result.credential_public_key,
        &challenge,
        &assertions[0],
    );
    if is_success {
        print_success("-- Verify Assertion Success");
    } else {
        print_error("-- ! Verify Assertion Failed");
    }

    println!();

    Ok(())
}

fn with_large_blob_key(device: &FidoKeyHid, rpid: &str, pin: &str) -> Result<()> {
    print_section("----- with large_blob_key -----");

    // The largeBlobKey extension is only defined for discoverable credentials,
    // so this test lives here rather than in test-with-pin-non-rk.
    let is_supported = device.enable_info_option(&InfoOption::LargeBlobs)?;
    if !is_supported.unwrap_or(false) {
        print_info("LargeBlobs not supported, skipping test.");
        println!();
        return Ok(());
    }

    print_step("- Register");
    let challenge = verifier::create_challenge();
    let user_entity = PublicKeyCredentialUserEntity::new(
        Some(b"8888"),
        Some("large blob key"),
        Some("LARGE BLOB KEY"),
    );
    let ext = Mext::LargeBlobKey((Some(true), None));

    let mut strbuf = StrBuf::new(20);
    print_info(
        strbuf
            .append("- rpid", &rpid)
            .appenh("- challenge", &challenge)
            .append("- user_entity", &user_entity)
            .build(),
    );

    let make_credential_args = MakeCredentialArgsBuilder::new(rpid, &challenge)
        .pin(pin)
        .user_entity(&user_entity)
        .resident_key()
        .extensions(&[ext])
        .build();

    let attestation = device.make_credential_with_args(&make_credential_args)?;
    print_success("-- Register Success");
    print_info(&format!(
        "-- Created key type: {:?}",
        attestation.credential_publickey.key_type
    ));
    let find = attestation
        .extensions
        .iter()
        .find(|it| matches!(it, Mext::LargeBlobKey((_, _))));
    if let Some(Mext::LargeBlobKey((_, large_blob_key))) = find {
        print_info(&format!(
            "--- Large Blob Key = {}",
            util::to_hex_str(&large_blob_key.clone().unwrap())
        ));
    } else {
        print_error("--- Large Blob Key Not Found");
    }
    debug!("Attestation");
    debug!("{}", attestation);

    print_step("-- Verify Attestation");
    let verify_result = verifier::verify_attestation(rpid, &challenge, &attestation);
    if verify_result.is_success {
        print_success("-- Verify Attestation Success");
    } else {
        print_error("-- ! Verify Attestation Failed");
    }

    print_step("- Authenticate");
    let challenge = verifier::create_challenge();
    let ext = Gext::LargeBlobKey((Some(true), None));

    let get_assertion_args = GetAssertionArgsBuilder::new(rpid, &challenge)
        .pin(pin)
        .extensions(&[ext])
        .build();

    let assertions = device.get_assertion_with_args(&get_assertion_args)?;
    print_success("-- Authenticate Success");
    let find = assertions[0]
        .extensions
        .iter()
        .find(|it| matches!(it, Gext::LargeBlobKey((_, _))));
    if let Some(Gext::LargeBlobKey((_, large_blob_key))) = find {
        print_info(&format!(
            "--- Large Blob Key = {}",
            util::to_hex_str(&large_blob_key.clone().unwrap())
        ));
    } else {
        print_error("--- Large Blob Key Not Found");
    }

    print_info(&format!("-- Assertion Num = {:?}", assertions.len()));
    for assertion in &assertions {
        debug!("- assertion = {}", assertion);
        print_info(&format!("- user = {}", assertion.user));
    }

    print_step("-- Verify Assertion");
    let is_success = verifier::verify_assertion(
        rpid,
        &verify_result.credential_public_key,
        &challenge,
        &assertions[0],
    );
    if is_success {
        print_success("-- Verify Assertion Success");
    } else {
        print_error("-- ! Verify Assertion Failed");
    }

    println!();

    Ok(())
}

/// The hmac-secret outputs of an assertion: one for each salt.
fn hmac_secrets(extensions: &[Gext]) -> Vec<[u8; 32]> {
    extensions
        .iter()
        .flat_map(|it| match it {
            Gext::HmacSecret(Some(output)) => vec![*output],
            Gext::HmacSecret2(Some((output1, output2))) => vec![*output1, *output2],
            _ => vec![],
        })
        .collect()
}

fn with_hmac_secret_for_two_users(device: &FidoKeyHid, rpid: &str, pin: &str) -> Result<()> {
    print_section("----- with hmac-secret for two users -----");

    let hmac_secret = "hmac-secret".to_string();
    let info = device.get_info()?;
    if !info.extensions.contains(&hmac_secret) {
        print_info("hmac-secret not supported, skipping test.");
        println!();
        return Ok(());
    }

    // Some older authenticators send the output of the first user for the second one too, and
    // the library leaves it out. Newer ones, which support protocol two, have to send the right one.
    let may_be_missing = !info.pin_uv_auth_protocols.contains(&2);

    for (id, name) in [(b"hmac-1", "hmac 1"), (b"hmac-2", "hmac 2")] {
        print_step(&format!("- Register {}", name));
        let challenge = verifier::create_challenge();
        let user_entity = PublicKeyCredentialUserEntity::new(Some(id), Some(name), Some(name));
        let make_credential_args = MakeCredentialArgsBuilder::new(rpid, &challenge)
            .pin(pin)
            .user_entity(&user_entity)
            .resident_key()
            .extensions(&[Mext::HmacSecret(Some(true))])
            .build();
        let attestation = device.make_credential_with_args(&make_credential_args)?;
        print_success("-- Register Success");
        print_info(&format!(
            "-- Created key type: {:?}",
            attestation.credential_publickey.key_type
        ));
    }

    let one_salt = Gext::create_hmac_secret_from_string("this is test-1");
    let two_salts = Gext::create_hmac_secret_2_from_string("this is test-1", "this is test-2");

    // Without a credential ID, the authenticator returns an assertion for each user.
    let mut assertions = vec![];
    for (salts, ext) in [(1, one_salt), (2, two_salts.clone())] {
        print_step(&format!("- Authenticate with {} salt(s)", salts));
        let challenge = verifier::create_challenge();
        let get_assertion_args = GetAssertionArgsBuilder::new(rpid, &challenge)
            .pin(pin)
            .extensions(&[ext])
            .build();
        let found = device.get_assertion_with_args(&get_assertion_args)?;
        print_info(&format!("-- Assertion Num = {:?}", found.len()));
        if found.len() == 2 {
            print_success("-- Verify Assertion Num Success");
        } else {
            print_error("-- ! Verify Assertion Num Failed");
        }
        assertions.extend(found.into_iter().map(|assertion| (salts, assertion)));
    }

    // Each output has to be the one that the same credential returns when it is asked for alone.
    let mut expected: Vec<(Vec<u8>, Vec<[u8; 32]>)> = vec![];
    for (index, (salts, assertion)) in assertions.iter().enumerate() {
        let id = &assertion.credential_id;
        if !expected.iter().any(|(known, _)| known == id) {
            print_step(&format!("- Authenticate {} alone", assertion.user.name));
            let challenge = verifier::create_challenge();
            let get_assertion_args = GetAssertionArgsBuilder::new(rpid, &challenge)
                .pin(pin)
                .credential_id(id)
                .extensions(std::slice::from_ref(&two_salts))
                .build();
            let alone = device.get_assertion_with_args(&get_assertion_args)?;
            expected.push((id.clone(), hmac_secrets(&alone[0].extensions)));
        }
        let (_, outputs) = expected.iter().find(|(known, _)| known == id).unwrap();

        let label = format!("HMAC Secret of {}, {} salt(s)", assertion.user.name, salts);
        let found = hmac_secrets(&assertion.extensions);
        if outputs.len() == 2 && found == outputs[..*salts] {
            print_success(&format!("-- Verify {} Success", label));
        } else if outputs.len() == 2 && found.is_empty() && index % 2 == 1 && may_be_missing {
            print_success(&format!("-- Verify {} Success: left out", label));
        } else {
            print_error(&format!(
                "-- ! Verify {} Failed: {} output(s)",
                label,
                found.len()
            ));
        }
    }

    println!();

    Ok(())
}

fn legacy_discoverable_credentials(device: &FidoKeyHid, rpid: &str, pin: &str) -> Result<()> {
    print_section("----- legacy_discoverable_credentials -----");

    print_step("- Register");
    let challenge = verifier::create_challenge();
    let user_entity =
        PublicKeyCredentialUserEntity::new(Some(b"1111"), Some("gebo"), Some("GEBO GEBO"));
    //let user_entity = PublicKeyCredentialUserEntity::new(Some(b"2222"),Some("gebo-2"),Some("GEBO GEBO-2"));

    let mut strbuf = StrBuf::new(20);
    print_info(
        strbuf
            .append("- rpid", &rpid)
            .appenh("- challenge", &challenge)
            .append("- user_entity", &user_entity)
            .build(),
    );

    let attestation = device.make_credential_rk(rpid, &challenge, Some(pin), &user_entity)?;

    print_success("-- Register Success");
    print_info(&format!(
        "-- Created key type: {:?}",
        attestation.credential_publickey.key_type
    ));
    debug!("Attestation");
    debug!("{}", attestation);

    print_step("-- Verify Attestation");
    let verify_result = verifier::verify_attestation(rpid, &challenge, &attestation);
    if verify_result.is_success {
        print_success("-- Verify Attestation Success");
    } else {
        print_error("-- ! Verify Attestation Failed");
    }

    print_step("- Authenticate");
    let challenge = verifier::create_challenge();
    let assertions = device.get_assertions_rk(rpid, &challenge, Some(pin))?;

    print_success("-- Authenticate Success");
    print_info(&format!("-- Assertion Num = {:?}", assertions.len()));
    for assertion in &assertions {
        //debug!("- assertion = {}", assertion);
        print_info(&format!("- user = {}", assertion.user));
    }

    print_step("-- Verify Assertion");
    let is_success = verifier::verify_assertion(
        rpid,
        &verify_result.credential_public_key,
        &challenge,
        &assertions[0],
    );
    if is_success {
        print_success("-- Verify Assertion Success");
    } else {
        print_error("-- ! Verify Assertion Failed");
    }

    println!();

    Ok(())
}
