//! The `enable_log` output for what this library does not know in an authenticator
//! reply. Only the member number or the extension name is printed, never the value,
//! which may be a secret.

use ciborium::value::Value;

pub(crate) fn unknown_member(enable_log: bool, reply: &str, member: impl Into<i128>) {
    if !enable_log {
        return;
    }
    let member = member.into();
    // CTAP numbers the members from 0x01.
    if member < 0 {
        println!("- unknown member in {} response: {}", reply, member);
    } else {
        println!("- unknown member in {} response: 0x{:02x}", reply, member);
    }
}

/// Every member of `map` but `known`, for a parser that reads only that one. It cannot
/// fail, so the log setting does not change the result of the parser.
pub(crate) fn unknown_members(enable_log: bool, reply: &str, map: &[(Value, Value)], known: i128) {
    for (key, _) in map {
        if let Value::Integer(member) = key {
            let member = i128::from(*member);
            if member != known {
                unknown_member(enable_log, reply, member);
            }
        }
    }
}

/// The name is escaped, so that it cannot add lines or control the terminal.
pub(crate) fn unknown_extension(enable_log: bool, reply: &str, name: &str) {
    if enable_log {
        println!("- unknown extension in {} response: {:?}", reply, name);
    }
}
