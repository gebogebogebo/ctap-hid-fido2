![license](https://img.shields.io/github/license/gebogebogebo/ctap-hid-fido2)
![macOS](https://img.shields.io/badge/macOS-Supported-orange)
![Windows](https://img.shields.io/badge/Windows-Supported-orange)
![Raspberry-Pi](https://img.shields.io/badge/Raspberry_Pi-Supported-orange)



# ctap-hid-fido2
Rust FIDO2 CTAP library ( and cli tool [ctapcli](README_ctapcli.md) ).

Authentication using FIDO2-compliant security keys (e.g. Yubikey) is possible.

## Features
- Register and Authenticate.
- Register or change PIN.
- Enrollment and deletion of fingerprints.
- Management of credentials recorded in security keys.

## Version
- [Version](README_Version.md)
- **4.0.0** adds ES384 (P-384) and prefers it by default, in response to [NIST's new transition timelines](https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition).


## How to use Registration and Authentication

```rust
use ctap_hid_fido2::{
    fidokey::{GetAssertionArgsBuilder, MakeCredentialArgsBuilder},
    verifier, Cfg, FidoKeyHidFactory,
};

fn main() {
    let rpid = "reg-auth-example-app";
    let pin = get_input_with_message("input PIN:");

    println!("Register");
    // create `challenge`
    let challenge = verifier::create_challenge();

    // create `MakeCredentialArgs`
    let make_credential_args = MakeCredentialArgsBuilder::new(rpid, &challenge)
        .pin(&pin)
        .build();

    // create `FidoKeyHid`
    let device = FidoKeyHidFactory::create(&Cfg::init()).unwrap();

    // get `Attestation` Object
    let attestation = device
        .make_credential_with_args(&make_credential_args)
        .unwrap();
    println!("- Register Success");

    // verify `Attestation` Object
    let verify_result = verifier::verify_attestation(rpid, &challenge, &attestation);
    if !verify_result.is_success {
        println!("- ! Verify Failed");
        return;
    }

    // store Credential Id and Publickey
    let userdata_credential_id = verify_result.credential_id;
    let userdata_credential_public_key = verify_result.credential_public_key;

    println!("Authenticate");
    // create `challenge`
    let challenge = verifier::create_challenge();

    // create `GetAssertionArgs`
    let get_assertion_args = GetAssertionArgsBuilder::new(rpid, &challenge)
        .pin(&pin)
        .credential_id(&userdata_credential_id)
        .build();

    // get `Assertion` Object
    let assertions = device.get_assertion_with_args(&get_assertion_args).unwrap();
    println!("- Authenticate Success");

    // verify `Assertion` Object
    if !verifier::verify_assertion(
        rpid,
        &userdata_credential_public_key,
        &challenge,
        &assertions[0],
    ) {
        println!("- ! Verify Assertion Failed");
    }
}

pub fn get_input() -> String {
    let mut word = String::new();
    std::io::stdin().read_line(&mut word).ok();
    return word.trim().to_string();
}

pub fn get_input_with_message(message: &str) -> String {
    println!("{}", message);
    let input = get_input();
    println!();
    input
}
```

- See [How to use](#How to use) and [Examples](#Examples) for detailed instructions.




## Description
**ctap-hid-fido2** is a crate implementing CTAP 2.0 , 2.1 and 2.2, allowing direct control of FIDO2-compliant Authenticators such as Yubikey.<br>For more information on FIDO, see [FIDO Alliance Page](https://fidoalliance.org/).



- Implements FIDO2 CTAP 2.0 & 2.1 & 2.2(HID)
- [Client to Authenticator Protocol (CTAP)](https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html)
- FIDO keys
  - The library is not limited to specific models. It finds any FIDO2 security key connected over USB HID.
  - Tested before each release:
    - [YubiKey Bio](https://www.yubico.com/products/yubikey-bio-series/) (firmware 5.5)
    - [YubiKey 5 Series](https://www.yubico.com/products/) (firmware 5.7 and [5.8](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-firmware-5.8.html))
    - Security Key by Yubico (an older model without Ed25519 and ES384)
  - Worked with earlier versions, but not tested recently:
    - FEITIAN ePass FIDO (A4B), BioPass K27 and AllinPass FIDO2 K33
    - [SoloKey](https://github.com/solokeys/solo)
    - [Nitrokey FIDO2](https://www.nitrokey.com/)
    - [OpenSK](https://github.com/google/OpenSK)
    - Idem Key
  - Available features depend on the key. Check them with [Get Info](README_Get_Info.md).
  - If you try another key, please report the result in an [issue](https://github.com/gebogebogebo/ctap-hid-fido2/issues).



## Author
gebo




## Build and run

#### macOS

Nothing in particular to worry about using it.



#### Windows

- **Run as administrator**

In Windows, the security key via HID cannot be accessed unless the executing exe has administrator privileges.



#### raspberry Pi

- **installing the `pkg-config` and `libudev` packages**

(The same may be true for Linux, such as Ubuntu)

If the build fails with `Unable to find libudev`, install them as follows.

```sh
sudo apt install -y pkg-config libudev-dev
```



## Cargo features (crypto backend)

This crate uses either **ring** or **aws-lc-rs** for cryptography. Choose one via Cargo features.

| Feature | Description |
|---------|-------------|
| **ring** | Default. Uses [ring](https://github.com/briansmith/ring) as the crypto backend. |
| **aws-lc-rs** | Uses [aws-lc-rs](https://github.com/aws/aws-lc-rs) (Apache 2.0 / BSD). |
| **fips** | Builds aws-lc-rs in FIPS-validated mode. For regulated environments. |

- By default **ring** is enabled (`default = ["ring"]`).
- To use **aws-lc-rs**: `cargo build --no-default-features --features aws-lc-rs`
- To use **FIPS** mode: `cargo build --no-default-features --features fips`  
  FIPS build requires **Go** and **CMake** (e.g. `brew install go cmake` on macOS).

When using as a dependency:

```toml
ctap-hid-fido2 = "4.0"   # default: ring
ctap-hid-fido2 = { version = "4.0", default-features = false, features = ["aws-lc-rs"] }
ctap-hid-fido2 = { version = "4.0", default-features = false, features = ["fips"] }
```



## How to use

**PIN has to be set**

Unless noted in the following Examples, a PIN must be set in the Authenticator.



**create FidoKeyHid object**

First, create a device object with `FidoKeyHidFactory::create`.

If no Authenticator can be detected on the HID device, an error will result.

```rust
use ctap_hid_fido2::{Cfg, FidoKeyHidFactory};
...

let device = match FidoKeyHidFactory::create(&Cfg::init()) {
  Ok(d) => d,
  Err(e) => {
      println!("error: {:?}", e);
      return;
  }
};
```

If more than one Authenticator is detected, an error will result. See the following description for **Multi-Authenticator support**



**Cfg**

The argument `Cfg` is fine with the default value you create using `init()`, but you can customize it to change the behavior a bit, see [Cfg definition](https://github.com/gebogebogebo/ctap-hid-fido2/blob/c2d23ee10bcb280cbc3d78f27f0244418f46e794/src/lib.rs#L53-L67).



**FidoKeyHid**

Use Authenticator with the methods implemented in `FidoKeyHid`.<br>For example, `get_pin_retries()` can be used to obtain the number of PIN retries.

```rust
match device.get_pin_retries() {
    Ok(retry) => println!("{}", retry),
    Err(e) => println!("error: {:?}", e),
}
```



**Multi-Authenticator support**

If you have multiple Authenticators connected to the HID and want to control each device individually, use `get_fidokey_devices()` and `create_by_params()`.

```rust
let devs = ctap_hid_fido2::get_fidokey_devices();
for dev in devs {
  println!("- vid=0x{:04x} , pid=0x{:04x} , info={:?}",dev.vid, dev.pid, dev.info);

  let fidokey = FidoKeyHidFactory::create_by_params(&vec![dev.param], &Cfg::init()).unwrap();
  let info = fidokey.get_info().unwrap();
  println!("{}", info);
}
```



## Examples

See the following links for examples of various patterns.

- [Register and Authenticate Examples](README_Register_and_Authenticate.md)

- [Get Authenticator info and Util Examples](README_Get_Info.md)
- [Credential management (CTAP 2.1)](README_Credential_management.md)
- [Biometric management (CTAP 2.1)](README_Biometric_management.md)
- [Authenticator Config(CTAP 2.1)](README_Authenticator_Config.md)
- [Large Blob(CTAP 2.1)](README_Large_Blob.md)



## CLI tool

CLI tool can be used.

- [ctapcli](README_ctapcli.md)
