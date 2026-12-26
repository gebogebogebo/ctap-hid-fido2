use crate::crypto::rand::{self, SecureRandom};
use crate::{ctapdef, fidokey::FidoKeyHid, util};
use anyhow::{anyhow, Error, Result};
use std::{thread, time};
use zeroize::Zeroizing;

//pub const USAGE_PAGE_FIDO: u16 = 0xf1d0;

pub const CTAP_FRAME_INIT: u8 = 0x80;
pub const PACKET_SIZE: usize = 1 + 64;
const PAYLOAD_SIZE_AN_INITIALIZATION_PACKET: usize = 64 - 7;
const PAYLOAD_SIZE_A_CONTINUATION_PACKET: usize = 64 - 5;

// CTAPHID Command
const CTAPHID_MSG: u8 = CTAP_FRAME_INIT | 0x03;
const CTAPHID_INIT: u8 = CTAP_FRAME_INIT | 0x06;
const CTAPHID_WINK: u8 = CTAP_FRAME_INIT | 0x08;
const CTAPHID_CBOR: u8 = CTAP_FRAME_INIT | 0x10;
const CTAPHID_CANCEL: u8 = CTAP_FRAME_INIT | 0x11;
//This command code is used in response messages only.
const CTAPHID_ERROR: u8 = CTAP_FRAME_INIT | 0x3F;
const CTAPHID_KEEPALIVE: u8 = CTAP_FRAME_INIT | 0x3B;

const CTAPHID_KEEPALIVE_STATUS_PROCESSING: u8 = 1; // The authenticator is still processing the current request.
const CTAPHID_KEEPALIVE_STATUS_UPNEEDED: u8 = 2; // The authenticator is waiting for user presence.

// Should the user presence message be shown for this CTAPHID_KEEPALIVE status?
// Only `processing` is known not to require user presence, so it is the only status
// that suppresses the message. Any other value (including out-of-spec ones) falls back
// to showing it, so a device that needs a touch never leaves the user without a prompt.
fn should_show_keep_alive_msg(status: u8) -> bool {
    status != CTAPHID_KEEPALIVE_STATUS_PROCESSING
}

fn get_keep_alive_status_message(status: u8) -> String {
    match status {
        CTAPHID_KEEPALIVE_STATUS_PROCESSING => "processing".to_string(),
        CTAPHID_KEEPALIVE_STATUS_UPNEEDED => "up-needed".to_string(),
        _ => format!("unknown(0x{:02x})", status),
    }
}

// Function to generate random nonce
fn generate_random_nonce() -> [u8; 8] {
    let rng = rand::SystemRandom::new();
    let mut nonce = [0u8; 8];
    rng.fill(&mut nonce)
        .expect("failed to generate random nonce");
    nonce
}

pub fn ctaphid_init(device: &FidoKeyHid) -> Result<[u8; 4]> {
    // CTAPHID_INIT
    let mut cmd: [u8; 65] = [0; 65];

    // Report ID
    cmd[0] = 0x00;

    // cid-dmy (broadcast channel ID)
    cmd[1] = 0xff;
    cmd[2] = 0xff;
    cmd[3] = 0xff;
    cmd[4] = 0xff;

    // command
    cmd[5] = CTAPHID_INIT;

    // len
    cmd[6] = 0x00;
    cmd[7] = 0x08;

    // Generate random nonce
    let nonce = generate_random_nonce();
    cmd[8..16].copy_from_slice(&nonce);

    if device.enable_log {
        println!("CTAPHID_INIT = {}", util::to_hex_str(&cmd));
    }

    device.write(&cmd).map_err(Error::msg)?;
    let buf = device.read().map_err(Error::msg)?;

    if device.enable_log {
        println!("CTAPHID_INIT response = {}", util::to_hex_str(&buf));
    }

    // Check if the received buffer includes Report ID (0x00)
    let has_report_id = buf.len() == 65 && buf[0] == 0x00;
    // Determine the starting offset for the data section (nonce start)
    let data_offset = if has_report_id { 8 } else { 7 };

    // Extract and verify nonce from the response
    let response_nonce = &buf[data_offset..data_offset + 8];

    if device.enable_log {
        println!("=== NONCE INFO ===");
        println!("SENT NONCE: {}", util::to_hex_str(&nonce));
        println!("RECV NONCE: {}", util::to_hex_str(response_nonce));
    }

    if nonce != response_nonce {
        return Err(anyhow!("Nonce verification failed"));
    }

    // CID follows immediately after the nonce
    let cid_offset = data_offset + 8;
    let cid = [
        buf[cid_offset],
        buf[cid_offset + 1],
        buf[cid_offset + 2],
        buf[cid_offset + 3],
    ];

    if device.enable_log {
        println!("CID: {}", util::to_hex_str(&cid));
    }

    // Return the dynamically adjusted CID
    Ok(cid)
}

fn get_responce_status(packet: &[u8]) -> Result<(u8, u16, u8)> {
    // cid
    //println!("- cid: {:?}", &packet[0..4]);
    // cmd
    //println!("- cmd: 0x{:2X}", packet[4]);

    let command = packet[4];

    // response size
    let payload_size = ((packet[5] as u16) << 8) + packet[6] as u16;

    // status
    let response_status = if command == CTAPHID_MSG {
        // U2F data ends with SW1 SW2, so it needs at least 2 bytes.
        if payload_size < 2 {
            return Err(anyhow!("u2f response size error?"));
        }
        // U2F(SW1: second to last byte of data, data starts at offset 7)
        let sw1_index = 7 + payload_size as usize - 2;
        *packet
            .get(sw1_index)
            .ok_or_else(|| anyhow!("u2f response size error?"))?
    } else {
        // CTAP(first byte of data)
        packet[7]
    };

    Ok((command, payload_size, response_status))
}

fn is_responce_error(status: (u8, u16, u8)) -> bool {
    if status.0 == CTAPHID_MSG {
        status.2 != 0x90
    } else {
        status.2 != 0x00
    }
}

fn get_status_message(status: (u8, u16, u8)) -> String {
    if status.0 == CTAPHID_MSG {
        ctapdef::get_u2f_status_message(status.2)
    } else {
        ctapdef::get_ctap_status_message(status.2)
    }
}

fn get_data(status: (u8, u16, u8), payload: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let statindex = if status.0 == CTAPHID_MSG { 0 } else { 1 };

    // data size
    let datasize = if status.0 == CTAPHID_MSG {
        // remove SW1 , SW2
        status
            .1
            .checked_sub(2)
            .ok_or_else(|| anyhow!("response size error"))?
    } else {
        status.1
    };

    // The device may claim more data than it actually sent.
    if usize::from(datasize) > payload.len() {
        return Err(anyhow!("response size error"));
    }

    // get CBOR
    let data = payload.get(statindex..datasize.into()).unwrap_or_default();
    Ok(Zeroizing::new(data.to_vec()))
}

/// The packet is empty when no CBOR or MSG response was received.
fn ctaphid_cbor_responce_get_payload_1(packet: &[u8]) -> Result<&[u8]> {
    packet
        .get(7..64)
        .ok_or_else(|| anyhow!("no valid response packet"))
}

fn ctaphid_cbor_responce_get_payload_2(packet: &[u8]) -> &[u8] {
    &packet[5..64]
}

/// The data of a response whose first packet is `packet_1st`, reading the packets
/// that follow with `read`. The buffer is sized up front, so appending never
/// leaves an unwiped copy behind.
pub(crate) fn read_response(
    st: (u8, u16, u8),
    packet_1st: &[u8],
    mut read: impl FnMut() -> Result<Zeroizing<Vec<u8>>, String>,
) -> Result<Zeroizing<Vec<u8>>> {
    let payload_size = usize::from(st.1);
    let mut payload = Zeroizing::new(Vec::with_capacity(payload_size + PACKET_SIZE));
    payload.extend_from_slice(ctaphid_cbor_responce_get_payload_1(packet_1st)?);

    // Is Exists Next Packet?
    for _ in 1..=100 {
        if payload.len() >= payload_size {
            break;
        }
        let packet =
            read().map_err(|_| anyhow!("read err = {}", ctapdef::get_ctap_status_message(0xfe)))?;
        payload.extend_from_slice(ctaphid_cbor_responce_get_payload_2(&packet));
    }

    get_data(st, &payload)
}

fn create_initialization_packet(cid: &[u8], commoand: u8, payload: &[u8]) -> (Vec<u8>, bool) {
    let mut cmd: Vec<u8> = vec![0; PACKET_SIZE];

    // Report ID
    // The first byte of data must contain the Report ID.
    // For devices which only support a single report, this must be set to 0x0.
    cmd[0] = 0x00;

    // cid
    cmd[1] = cid[0];
    cmd[2] = cid[1];
    cmd[3] = cid[2];
    cmd[4] = cid[3];

    // Command identifier (bit 7 always set)
    // ex. CTAP_FRAME_INIT(0x80) | CTAPHID_CBOR (0x10)
    cmd[5] = commoand;

    // High part of payload length
    cmd[6] = ((payload.len() as u16) >> 8) as u8;
    // Low part of payload length
    cmd[7] = payload.len() as u8;

    // payload
    let mut size = payload.len();
    let mut next = false;
    if payload.len() > PAYLOAD_SIZE_AN_INITIALIZATION_PACKET {
        size = PAYLOAD_SIZE_AN_INITIALIZATION_PACKET;
        next = true;
    }

    cmd[8..(size + 8)].clone_from_slice(&payload[..size]);

    (cmd, next)
}

fn create_continuation_packet(seqno: u8, cid: &[u8], payload: &[u8]) -> (Vec<u8>, bool) {
    let mut cmd: Vec<u8> = vec![0; PACKET_SIZE];

    // Report ID
    cmd[0] = 0x00;

    // cid
    cmd[1] = cid[0];
    cmd[2] = cid[1];
    cmd[3] = cid[2];
    cmd[4] = cid[3];

    // seq
    cmd[5] = seqno;

    let index: usize = PAYLOAD_SIZE_AN_INITIALIZATION_PACKET
        + PAYLOAD_SIZE_A_CONTINUATION_PACKET * (seqno as usize);

    // payload
    let mut size: usize = payload.len() - index;
    let mut next = false;
    if size > PAYLOAD_SIZE_A_CONTINUATION_PACKET {
        size = PAYLOAD_SIZE_A_CONTINUATION_PACKET;
        next = true;
    }

    cmd[6..(size + 6)].clone_from_slice(&payload[index..(size + index)]);
    (cmd, next)
}

pub fn ctaphid_wink(device: &FidoKeyHid) -> Result<()> {
    // CTAPHID_WINK
    let mut cmd: [u8; 65] = [0; 65];

    // Report ID
    cmd[0] = 0x00;

    // Get CID from device
    let cid = device.get_cid()?;

    // cid-dmy
    cmd[1] = cid[0];
    cmd[2] = cid[1];
    cmd[3] = cid[2];
    cmd[4] = cid[3];

    // command
    cmd[5] = CTAPHID_WINK;

    // len
    cmd[6] = 0x00;
    cmd[7] = 0x00;

    if device.enable_log {
        println!("- wink({:02})    = {:?}", cmd.len(), util::to_hex_str(&cmd));
    }

    device.write(&cmd).map_err(Error::msg)?;

    let _buf = device.read().map_err(Error::msg)?;

    if device.enable_log {
        println!(
            "- response wink({:02})    = {:?}",
            _buf.len(),
            util::to_hex_str(&_buf)
        );
    }

    Ok(())
}

pub fn ctaphid_cancel(device: &FidoKeyHid) -> Result<()> {
    // CTAPHID_CANCEL
    let mut cmd: [u8; 65] = [0; 65];

    // Report ID
    cmd[0] = 0x00;

    // Get CID from device
    let cid = device.get_cid()?;

    // cid
    cmd[1] = cid[0];
    cmd[2] = cid[1];
    cmd[3] = cid[2];
    cmd[4] = cid[3];

    // command
    cmd[5] = CTAPHID_CANCEL;

    // len (0)
    cmd[6] = 0x00;
    cmd[7] = 0x00;

    if device.enable_log {
        println!("CTAPHID_CANCEL = {}", util::to_hex_str(&cmd));
    }

    device.write(&cmd).map_err(Error::msg)?;
    // Cancel command may not return a response or may return an error if no operation to cancel.
    // For now, we don't expect a specific response, just that the command was sent.
    // If a response is read here, it might block indefinitely if the authenticator doesn't send one.
    Ok(())
}

fn ctaphid_cbormsg(device: &FidoKeyHid, command: u8, payload: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if device.enable_log {
        println!();
        println!("-- send cbor({:02})", payload.len());
        println!("{}", util::to_hex_str(payload));
        println!("--");
    }

    // Get CID
    let cid = device.get_cid()?;

    // initialization_packet
    let res = create_initialization_packet(&cid, command, payload);
    //println!("CTAPHID_CBOR(0) = {}", util::to_hex_str(&res.0));

    // Write data to device
    let _res = device.write(&res.0).map_err(Error::msg)?;
    //println!("Wrote: {:?} byte", res);

    // next
    if res.1 {
        for seqno in 0..100 {
            let res = create_continuation_packet(seqno, &cid, payload);
            //println!("CTAPHID_CBOR(1) = {}", util::to_hex_str(&res.0));
            let _res = device.write(&res.0).map_err(Error::msg)?;
            if !res.1 {
                break;
            }
        }
    }

    // read - 1st packet
    let mut keep_alive_msg_flag = false;
    let mut st: (u8, u16, u8) = (0, 0, 0);
    let mut packet_1st = Zeroizing::new(vec![]);
    for _counter in 0..500 {
        // println!("counter: {:?}", _counter);

        let buf = match device.read() {
            Ok(res) => res,
            Err(_error) => {
                let msg = format!("read err = {}", ctapdef::get_ctap_status_message(0xfe));
                return Err(anyhow!(msg));
            }
        };
        //println!("Read: {:?} byte", res);

        if command != CTAPHID_CBOR && command != CTAPHID_MSG {
            return Ok(buf);
        }

        st = get_responce_status(&buf)?;
        if st.0 == CTAPHID_CBOR || st.0 == CTAPHID_MSG {
            packet_1st = buf;
            break;
        } else if st.0 == CTAPHID_KEEPALIVE {
            if device.enable_log {
                println!(
                    "CTAPHID_KEEPALIVE status = {}",
                    get_keep_alive_status_message(st.2)
                );
            }
            if !keep_alive_msg_flag
                && should_show_keep_alive_msg(st.2)
                && device.enable_keep_alive_msg
                && !device.keep_alive_msg.is_empty()
            {
                if device.keep_alive_msg_to_stderr {
                    eprintln!("{}", device.keep_alive_msg);
                } else {
                    println!("{}", device.keep_alive_msg);
                }
                keep_alive_msg_flag = true;
            }
            thread::sleep(time::Duration::from_millis(100));
        } else if st.0 == CTAPHID_ERROR {
            if device.enable_log {
                println!("CTAPHID_ERROR Error code = 0x{:02x}", st.2);
            }
            break;
        } else {
            if device.enable_log {
                println!("err");
            }
            break;
        }
    }

    //println!("payload_size = {:?} byte", payload_size);
    //println!("response_status = 0x{:02X}", st.2);

    if is_responce_error(st) {
        Err(anyhow!(format!(
            "response_status err = {}",
            get_status_message(st)
        )))
    } else {
        let data = read_response(st, &packet_1st, || device.read())?;

        if device.enable_log {
            println!();
            println!("## response cbor({:02})", data.len());
            println!("{}", util::to_hex_str(&data));
            println!("##");
        }

        Ok(data)
    }
}

pub fn ctaphid_cbor(device: &FidoKeyHid, payload: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    ctaphid_cbormsg(device, CTAPHID_CBOR, payload)
}

pub fn ctaphid_msg(device: &FidoKeyHid, payload: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    ctaphid_cbormsg(device, CTAPHID_MSG, payload)
}

pub fn send_apdu(
    device: &FidoKeyHid,
    cla: u8,
    ins: u8,
    p1: u8,
    p2: u8,
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    /*
    Packs and sends an APDU for use in CTAP1 commands.
    This is a low-level method mainly used internally. Avoid calling it
    directly if possible, and use the get_version, register, and
    authenticate methods if possible instead.
    :param cla: The CLA parameter of the request.
    :param ins: The INS parameter of the request.
    :param p1: The P1 parameter of the request.
    :param p2: The P2 parameter of the request.
    :param data: The body of the request.
    :return: The response APDU data of a successful request.
    :raise: ApduError
    */

    let mut apdu: Vec<u8> = vec![0; 7 + data.len()];
    // reserved
    apdu[0] = cla;
    // U2F Command
    apdu[1] = ins;
    // param-1
    apdu[2] = p1;
    // param-2
    apdu[3] = p2;

    // data-len(3byte)
    apdu[4] = 0;
    // High part of payload length
    apdu[5] = ((data.len() as u16) >> 8) as u8;
    // Low part of payload length
    apdu[6] = data.len() as u8;

    // data
    let size = data.len();
    apdu[7..(size + 7)].clone_from_slice(&data[..size]);

    ctaphid_msg(device, &apdu)
}

/*
https://github.com/Yubico/python-fido2/blob/master/fido2/ctap1.py#L214
    def send_apdu(self, cla=0, ins=0, p1=0, p2=0, data=b""):
        """Packs and sends an APDU for use in CTAP1 commands.
        This is a low-level method mainly used internally. Avoid calling it
        directly if possible, and use the get_version, register, and
        authenticate methods if possible instead.
        :param cla: The CLA parameter of the request.
        :param ins: The INS parameter of the request.
        :param p1: The P1 parameter of the request.
        :param p2: The P2 parameter of the request.
        :param data: The body of the request.
        :return: The response APDU data of a successful request.
        :raise: ApduError
        """
        apdu = struct.pack(">BBBBBH", cla, ins, p1, p2, 0, len(data)) + data + b"\0\0"

        response = self.device.call(CTAPHID.MSG, apdu)
        status = struct.unpack(">H", response[-2:])[0]
        data = response[:-2]
        if status != APDU.OK:
            raise ApduError(status, data)
        return data
*/

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_should_show_keep_alive_msg_processing() {
        // The authenticator is only processing, no touch is required.
        assert!(!should_show_keep_alive_msg(
            CTAPHID_KEEPALIVE_STATUS_PROCESSING
        ));
    }

    #[test]
    fn test_should_show_keep_alive_msg_upneeded() {
        assert!(should_show_keep_alive_msg(
            CTAPHID_KEEPALIVE_STATUS_UPNEEDED
        ));
    }

    #[test]
    fn test_should_show_keep_alive_msg_unknown_status() {
        // Out-of-spec values fall back to showing the message.
        assert!(should_show_keep_alive_msg(0x00));
        assert!(should_show_keep_alive_msg(0x03));
        assert!(should_show_keep_alive_msg(0xff));
    }

    #[test]
    fn test_get_keep_alive_status_message() {
        assert_eq!(
            get_keep_alive_status_message(CTAPHID_KEEPALIVE_STATUS_PROCESSING),
            "processing"
        );
        assert_eq!(
            get_keep_alive_status_message(CTAPHID_KEEPALIVE_STATUS_UPNEEDED),
            "up-needed"
        );
        assert_eq!(get_keep_alive_status_message(0xff), "unknown(0xff)");
    }

    // Build a 64-byte init frame: cid(4) cmd(1) bcnt(2) data(57).
    fn init_frame(cmd: u8, bcnt: u16) -> Vec<u8> {
        let mut packet = vec![0u8; 64];
        packet[4] = cmd;
        packet[5] = (bcnt >> 8) as u8;
        packet[6] = (bcnt & 0xff) as u8;
        packet
    }

    #[test]
    fn test_get_responce_status_u2f_reads_sw1() {
        // "U2F_V2" + 0x90 0x00
        let mut packet = init_frame(CTAPHID_MSG, 8);
        packet[7..15].copy_from_slice(b"U2F_V2\x90\x00");
        let status = get_responce_status(&packet).unwrap();
        assert_eq!(status, (CTAPHID_MSG, 8, 0x90));
        assert!(!is_responce_error(status));
    }

    #[test]
    fn test_get_responce_status_u2f_sw1_at_end_of_packet() {
        let mut packet = init_frame(CTAPHID_MSG, 58);
        packet[63] = 0x90;
        assert_eq!(
            get_responce_status(&packet).unwrap(),
            (CTAPHID_MSG, 58, 0x90)
        );
    }

    #[test]
    fn test_get_responce_status_u2f_bcnt_past_packet_is_error() {
        for bcnt in [59u16, 60, 64, 65, 0xffff] {
            let packet = init_frame(CTAPHID_MSG, bcnt);
            assert!(get_responce_status(&packet).is_err(), "bcnt={}", bcnt);
        }
    }

    #[test]
    fn test_get_responce_status_u2f_bcnt_too_small_is_error() {
        for bcnt in [0u16, 1] {
            let packet = init_frame(CTAPHID_MSG, bcnt);
            assert!(get_responce_status(&packet).is_err(), "bcnt={}", bcnt);
        }
    }

    #[test]
    fn test_get_data_cbor() {
        // status byte 0x00 followed by CBOR data
        let payload = vec![0x00, 0xa1, 0x01, 0x02];
        let data = get_data((CTAPHID_CBOR, 4, 0x00), &payload).unwrap();
        assert_eq!(*data, [0xa1, 0x01, 0x02]);
    }

    #[test]
    fn test_get_data_u2f() {
        // data + SW1 SW2
        let payload = vec![0x01, 0x02, 0x90, 0x00];
        let data = get_data((CTAPHID_MSG, 4, 0x90), &payload).unwrap();
        assert_eq!(*data, [0x01, 0x02]);
    }

    #[test]
    fn test_get_data_bcnt_past_payload_is_error() {
        // The device claims more bytes than were received.
        let payload = vec![0u8; 5957];
        assert!(get_data((CTAPHID_CBOR, 5957, 0x00), &payload).is_ok());
        assert!(get_data((CTAPHID_CBOR, 5958, 0x00), &payload).is_err());
        assert!(get_data((CTAPHID_CBOR, 0xffff, 0x00), &payload).is_err());
    }

    #[test]
    fn test_read_response_without_first_packet_is_error() {
        // An unexpected command whose status byte is 0 is not a status error, and
        // leaves the first packet empty.
        for command in [CTAPHID_WINK, CTAPHID_ERROR, CTAPHID_KEEPALIVE] {
            let status = get_responce_status(&init_frame(command, 1)).unwrap();
            assert!(!is_responce_error(status));
            let read = || panic!("must not read");
            assert!(read_response(status, &[], read).is_err());
        }
    }

    #[test]
    fn test_get_data_u2f_bcnt_too_small_is_error() {
        assert!(get_data((CTAPHID_MSG, 1, 0x90), &[0x90]).is_err());
    }
}
