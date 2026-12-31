#[deprecated(since = "3.8.0", note = "Internal API. It will be private in 4.0.0.")]
pub fn create_payload() -> Vec<u8> {
    // Command - authenticatorGetNextAssertion (0x08)
    vec![0x08]
}
