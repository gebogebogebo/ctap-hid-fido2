use zeroize::Zeroize;

/// A pinUvAuthToken. Its key is wiped when it is dropped.
#[derive(Clone)]
pub struct PinToken {
    pub key: Vec<u8>,
}

impl PinToken {
    pub fn new(data: &[u8]) -> PinToken {
        PinToken { key: data.to_vec() }
    }
}

impl Drop for PinToken {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
