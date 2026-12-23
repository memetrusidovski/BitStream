//! Feed arbitrary bytes to the frame decoder, as an untrusted peer does.

#![no_main]

use bs_wire::Frame;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(frame) = Frame::from_slice(data) else {
        return;
    };
    // RULE: The decoder accepts no frame the encoder cannot write, and the second
    //       encoding decodes to the same frame.
    let bytes = frame.to_bytes().expect("a decoded frame fits a frame");
    assert!(bytes.len() <= data.len());
    assert_eq!(Frame::from_slice(&bytes).as_ref(), Ok(&frame));
});
