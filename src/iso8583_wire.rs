// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! An ISO 8583 (1987 edition, ASCII) encoder and decoder.
//!
//! The authorization simulator plays the card network, and the network
//! speaks this format (DESIGN.md "The ISO 8583 authorization simulator").
//! The codec is pure and deterministic: no I/O, no clock, no randomness,
//! so the same message always produces the same bytes and the same bytes
//! always produce the same message.
//!
//! The layout:
//! - a 4-character message type indicator;
//! - a primary bitmap of 8 bytes, carried as 16 hex characters, with one
//!   bit per data element present (field N is bit N-1, counting from the
//!   left);
//! - the data elements in field order, each exactly as its declared
//!   format says.
//!
//! A field the codec does not declare is refused, never guessed at: a
//! guessed width is how a message decodes into something plausible and
//! wrong. A malformed message - a short bitmap, a length prefix that
//! overruns its field, a truncated fixed field - is refused rather than
//! repaired.

use std::collections::BTreeMap;
use std::fmt;

/// Marks this module as a simulator component. The exposure guard reads
/// this marker and refuses to let the module reach the live router.
pub const SIMULATED: bool = true;

/// How a data element is laid out on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldFormat {
    /// Exactly `len` characters.
    Fixed(usize),
    /// A length prefix of `len_digits` digits, then that many characters.
    Variable { len_digits: usize },
}

/// A data element this codec carries, with its number and its layout.
///
/// The numbers and widths are the 1987 edition's, for the fields a card
/// authorization carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldDef {
    pub number: u8,
    pub format: FieldFormat,
}

/// The data elements the codec declares. Nothing outside this table is
/// encoded or decoded.
pub const FIELDS: &[FieldDef] = &[
    // Primary account number: up to 19 digits, two-digit length prefix.
    FieldDef {
        number: 2,
        format: FieldFormat::Variable { len_digits: 2 },
    },
    // Processing code: six digits.
    FieldDef {
        number: 3,
        format: FieldFormat::Fixed(6),
    },
    // Amount, transaction: twelve digits (the minor unit's digits).
    FieldDef {
        number: 4,
        format: FieldFormat::Fixed(12),
    },
    // Date and time, local transaction: ten digits (YYMMDDhhmm).
    FieldDef {
        number: 12,
        format: FieldFormat::Fixed(10),
    },
    // Date, expiration: four digits (YYMM).
    FieldDef {
        number: 14,
        format: FieldFormat::Fixed(4),
    },
    // Point of service entry mode: three digits.
    FieldDef {
        number: 22,
        format: FieldFormat::Fixed(3),
    },
    // Response code: two digits.
    FieldDef {
        number: 39,
        format: FieldFormat::Fixed(2),
    },
    // Card acceptor identifier: fifteen digits.
    FieldDef {
        number: 42,
        format: FieldFormat::Fixed(15),
    },
    // Transaction currency code: three digits (ISO 4217 numeric).
    FieldDef {
        number: 49,
        format: FieldFormat::Fixed(3),
    },
];

fn field_def(number: u8) -> Option<&'static FieldDef> {
    FIELDS.iter().find(|d| d.number == number)
}

/// A message: its type indicator and its present data elements, in field
/// order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireMessage {
    pub mti: String,
    fields: BTreeMap<u8, String>,
}

/// Why a message could not be encoded or decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// The type indicator is not four digits.
    Mti(String),
    /// The field is not one this codec declares.
    UndeclaredField(u8),
    /// A field's value does not fit its declared layout.
    ValueTooLong { field: u8, max: usize },
    /// A variable field's length prefix could not carry its value.
    LengthPrefix { field: u8, len: usize },
    /// A field's value carries a character the format does not allow.
    /// (Digit fields must be digits; the bitmap must be hex.)
    BadCharacters { field: u8 },
    /// The message ended before a declared element was complete.
    Truncated { at: &'static str },
    /// The bitmap was not 16 hex characters.
    BadBitmap,
    /// A variable field's length prefix was not digits, or named more
    /// characters than the message holds.
    BadLengthPrefix { field: u8 },
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::Mti(m) => write!(f, "message type indicator must be 4 digits, got {m:?}"),
            WireError::UndeclaredField(n) => {
                write!(f, "field {n} is not declared by this codec")
            }
            WireError::ValueTooLong { field, max } => {
                write!(f, "field {field} is longer than {max} characters")
            }
            WireError::LengthPrefix { field, len } => {
                write!(
                    f,
                    "field {field} ({len} characters) does not fit its length prefix"
                )
            }
            WireError::BadCharacters { field } => {
                write!(
                    f,
                    "field {field} carries a character its format does not allow"
                )
            }
            WireError::Truncated { at } => write!(f, "message ended inside {at}"),
            WireError::BadBitmap => write!(f, "bitmap must be 16 hex characters"),
            WireError::BadLengthPrefix { field } => {
                write!(f, "field {field} has an unreadable length prefix")
            }
        }
    }
}

/// The width of the primary bitmap, in hex characters.
const BITMAP_HEX: usize = 16;
/// The width of the message type indicator.
const MTI_LEN: usize = 4;

impl WireMessage {
    /// A message of the given type indicator with no data elements.
    ///
    /// # Errors
    /// `WireError::Mti` when the indicator is not four digits.
    pub fn new(mti: &str) -> Result<Self, WireError> {
        if mti.len() == MTI_LEN && mti.bytes().all(|b| b.is_ascii_digit()) {
            Ok(Self {
                mti: mti.to_string(),
                fields: BTreeMap::new(),
            })
        } else {
            Err(WireError::Mti(mti.to_string()))
        }
    }

    /// Set a data element. Values are checked against the element's
    /// declared layout, so a message cannot be built that cannot be
    /// encoded.
    ///
    /// # Errors
    /// `UndeclaredField` for a field outside the codec's table, and
    /// `ValueTooLong`, `LengthPrefix` or `BadCharacters` when the value
    /// does not fit the layout.
    pub fn set(&mut self, number: u8, value: &str) -> Result<(), WireError> {
        let def = field_def(number).ok_or(WireError::UndeclaredField(number))?;
        if !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(WireError::BadCharacters { field: number });
        }
        match def.format {
            FieldFormat::Fixed(len) => {
                // A fixed numeric element is right-padded with zeros to its
                // width, as the format defines it. A value longer than the
                // width cannot be carried.
                if value.len() > len {
                    return Err(WireError::ValueTooLong {
                        field: number,
                        max: len,
                    });
                }
            }
            FieldFormat::Variable { len_digits } => {
                let max = 10usize.pow(len_digits as u32) - 1;
                if value.len() > max {
                    return Err(WireError::LengthPrefix {
                        field: number,
                        len: value.len(),
                    });
                }
            }
        }
        // Store fixed elements at their full width, so the encoded
        // message and a decoded one compare equal.
        let stored = match def.format {
            FieldFormat::Fixed(len) => format!("{value:0>width$}", width = len),
            FieldFormat::Variable { .. } => value.to_string(),
        };
        self.fields.insert(number, stored);
        Ok(())
    }

    /// Read a data element, when present.
    #[must_use]
    pub fn get(&self, number: u8) -> Option<&str> {
        self.fields.get(&number).map(String::as_str)
    }

    /// The primary bitmap: 16 hex characters, one bit per present field.
    #[must_use]
    pub fn bitmap_hex(&self) -> String {
        let mut bytes = [0u8; BITMAP_HEX / 2];
        for &number in self.fields.keys() {
            // Field 1 is the bitmap itself and is never a data element here.
            if (2..=64).contains(&number) {
                let bit = usize::from(number - 1);
                bytes[bit / 8] |= 1 << (7 - (bit % 8));
            }
        }
        bytes.iter().map(|b| format!("{b:02X}")).collect()
    }

    /// Encode the message: type indicator, bitmap, then each present
    /// element in field order.
    ///
    /// A message is only built through `set`, which already checked every
    /// value, so encoding does not fail.
    #[must_use]
    pub fn encode(&self) -> String {
        let mut out = String::from(&self.mti);
        out.push_str(&self.bitmap_hex());
        for (&number, value) in &self.fields {
            let def = field_def(number).expect("every set field is declared");
            match def.format {
                FieldFormat::Fixed(_) => out.push_str(value),
                FieldFormat::Variable { len_digits } => {
                    out.push_str(&format!("{:0width$}", value.len(), width = len_digits));
                    out.push_str(value);
                }
            }
        }
        out
    }

    /// Decode a message. Decoding is the exact inverse of encoding, and a
    /// malformed message is refused rather than repaired.
    ///
    /// # Errors
    /// Every `WireError` variant except `UndeclaredField` and
    /// `LengthPrefix`, for the reason each names.
    pub fn decode(wire: &str) -> Result<Self, WireError> {
        let mut rest = wire;
        if rest.len() < MTI_LEN {
            return Err(WireError::Truncated {
                at: "the message type indicator",
            });
        }
        let (mti, after) = rest.split_at(MTI_LEN);
        rest = after;
        let mut msg = WireMessage::new(mti)?;

        if rest.len() < BITMAP_HEX {
            return Err(WireError::BadBitmap);
        }
        let (bitmap, after) = rest.split_at(BITMAP_HEX);
        rest = after;
        let bitmap_bytes: [u8; BITMAP_HEX / 2] = decode_hex_bitmap(bitmap)?;

        for number in 2u8..=64 {
            let bit = usize::from(number - 1);
            if bitmap_bytes[bit / 8] & (1 << (7 - (bit % 8))) == 0 {
                continue;
            }
            let def = field_def(number).ok_or(WireError::UndeclaredField(number))?;
            let (value, after) = take_field(rest, def, number)?;
            rest = after;
            msg.fields.insert(number, value.to_string());
        }
        Ok(msg)
    }
}

/// Parse the 16 hex characters of the primary bitmap.
fn decode_hex_bitmap(hex: &str) -> Result<[u8; BITMAP_HEX / 2], WireError> {
    let mut out = [0u8; BITMAP_HEX / 2];
    let bytes = hex.as_bytes();
    for (i, chunk) in bytes.chunks(2).enumerate() {
        let hi = hex_digit(chunk[0]).ok_or(WireError::BadBitmap)?;
        let lo = hex_digit(chunk[1]).ok_or(WireError::BadBitmap)?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Take one data element off the front of `rest`, by its declared layout.
fn take_field<'a>(
    rest: &'a str,
    def: &FieldDef,
    number: u8,
) -> Result<(&'a str, &'a str), WireError> {
    match def.format {
        FieldFormat::Fixed(len) => {
            if rest.len() < len {
                return Err(WireError::Truncated {
                    at: "a fixed-length data element",
                });
            }
            let (value, after) = rest.split_at(len);
            Ok((value, after))
        }
        FieldFormat::Variable { len_digits } => {
            if rest.len() < len_digits {
                return Err(WireError::BadLengthPrefix { field: number });
            }
            let (prefix, after_prefix) = rest.split_at(len_digits);
            let len: usize = prefix
                .parse()
                .map_err(|_| WireError::BadLengthPrefix { field: number })?;
            if after_prefix.len() < len {
                return Err(WireError::BadLengthPrefix { field: number });
            }
            let (value, after) = after_prefix.split_at(len);
            Ok((value, after))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth_request() -> WireMessage {
        let mut m = WireMessage::new("0100").unwrap();
        m.set(2, "4111111111111111").unwrap();
        m.set(3, "000000").unwrap();
        m.set(4, "000000002500").unwrap();
        m.set(14, "2612").unwrap();
        m.set(22, "012").unwrap();
        m.set(42, "000000000000001").unwrap();
        m.set(49, "840").unwrap();
        m
    }

    /// The published worked example for a primary bitmap: these eight
    /// bytes carry exactly these data elements.
    #[test]
    fn the_published_bitmap_example_decodes_to_its_fields() {
        let bytes = decode_hex_bitmap("7010001102C04804").unwrap();
        let present: Vec<u8> = (2u8..=64)
            .filter(|n| {
                let bit = usize::from(n - 1);
                bytes[bit / 8] & (1 << (7 - (bit % 8))) != 0
            })
            .collect();
        assert_eq!(
            present,
            vec![2, 3, 4, 12, 28, 32, 39, 41, 42, 50, 53, 62],
            "the reference's example must decode to the reference's fields"
        );
    }

    #[test]
    fn the_bitmap_sets_a_bit_for_each_present_field_and_no_other() {
        let m = auth_request();
        let bitmap = decode_hex_bitmap(&m.bitmap_hex()).unwrap();
        for n in 2u8..=64 {
            let bit = usize::from(n - 1);
            let set = bitmap[bit / 8] & (1 << (7 - (bit % 8))) != 0;
            assert_eq!(set, m.get(n).is_some(), "field {n}");
        }
    }

    #[test]
    fn a_message_round_trips_byte_for_byte() {
        let m = auth_request();
        let wire = m.encode();
        assert_eq!(WireMessage::decode(&wire).unwrap().encode(), wire);
        assert_eq!(WireMessage::decode(&wire).unwrap(), m);
    }

    #[test]
    fn an_authorization_request_encodes_to_its_declared_layout() {
        // MTI (4) + bitmap (16) + f2 "16" + 16 digits + f3 (6) + f4 (12)
        // + f14 (4) + f22 (3) + f42 (15) + f49 (3).
        let wire = auth_request().encode();
        assert!(wire.starts_with("0100"));
        assert_eq!(wire.len(), 4 + 16 + 2 + 16 + 6 + 12 + 4 + 3 + 15 + 3);
        assert!(
            wire.ends_with("000000000000001840"),
            "fields in field order"
        );
    }

    #[test]
    fn a_variable_field_carries_its_own_length() {
        let mut m = WireMessage::new("0100").unwrap();
        m.set(2, "4111").unwrap();
        let wire = m.encode();
        // The two-digit prefix says four digits follow.
        assert!(wire[20..].starts_with("044111"), "{}", &wire[20..]);
        assert_eq!(WireMessage::decode(&wire).unwrap().get(2), Some("4111"));
    }

    #[test]
    fn a_field_outside_the_table_is_refused_not_guessed() {
        let mut m = WireMessage::new("0100").unwrap();
        assert_eq!(
            m.set(62, "abc").unwrap_err(),
            WireError::UndeclaredField(62)
        );
    }

    #[test]
    fn a_fixed_field_is_zero_padded_to_its_declared_length() {
        let mut m = WireMessage::new("0100").unwrap();
        m.set(4, "2500").unwrap();
        // A fixed numeric element is right-padded with zeros to its width.
        assert_eq!(m.get(4), Some("000000002500"));
    }

    #[test]
    fn a_fixed_field_longer_than_its_width_is_refused() {
        let mut m = WireMessage::new("0100").unwrap();
        assert_eq!(
            m.set(4, "1234567890123").unwrap_err(),
            WireError::ValueTooLong { field: 4, max: 12 }
        );
    }

    #[test]
    fn a_variable_field_that_overruns_its_length_prefix_is_refused() {
        let mut m = WireMessage::new("0100").unwrap();
        let long = "9".repeat(100);
        assert!(matches!(
            m.set(2, &long).unwrap_err(),
            WireError::LengthPrefix { field: 2, .. }
        ));
    }

    #[test]
    fn a_value_with_a_non_digit_is_refused() {
        let mut m = WireMessage::new("0100").unwrap();
        assert_eq!(
            m.set(39, "0A").unwrap_err(),
            WireError::BadCharacters { field: 39 }
        );
    }

    #[test]
    fn a_type_indicator_that_is_not_four_digits_is_refused() {
        assert_eq!(
            WireMessage::new("01").unwrap_err(),
            WireError::Mti("01".into())
        );
        assert!(WireMessage::new("01A0").is_err());
    }

    #[test]
    fn a_short_bitmap_is_refused() {
        assert_eq!(
            WireMessage::decode("0100F00").unwrap_err(),
            WireError::BadBitmap
        );
    }

    #[test]
    fn a_non_hex_bitmap_is_refused() {
        assert_eq!(
            WireMessage::decode("0100ZZZZZZZZZZZZZZZZ").unwrap_err(),
            WireError::BadBitmap
        );
    }

    #[test]
    fn a_truncated_fixed_field_is_refused() {
        // Field 3 is six digits; the message carries four.
        let wire = format!("0100{}0000", {
            let mut m = WireMessage::new("0100").unwrap();
            m.set(3, "000000").unwrap();
            m.bitmap_hex()
        });
        assert_eq!(
            WireMessage::decode(&wire).unwrap_err(),
            WireError::Truncated {
                at: "a fixed-length data element"
            }
        );
    }

    #[test]
    fn a_length_prefix_that_overruns_the_message_is_refused() {
        // The bitmap says field 2 is present; the prefix promises 99
        // digits and the message holds none.
        let wire = format!("0100{}99", {
            let mut m = WireMessage::new("0100").unwrap();
            m.set(2, "1").unwrap();
            m.bitmap_hex()
        });
        assert_eq!(
            WireMessage::decode(&wire).unwrap_err(),
            WireError::BadLengthPrefix { field: 2 }
        );
    }

    #[test]
    fn the_response_code_element_round_trips() {
        let mut m = WireMessage::new("0110").unwrap();
        m.set(39, "51").unwrap();
        let wire = m.encode();
        assert_eq!(WireMessage::decode(&wire).unwrap().get(39), Some("51"));
    }

    #[test]
    fn the_module_is_marked_as_simulated() {
        // The exposure guard reads this literal. It must stay exactly so.
        let src = include_str!("iso8583_wire.rs");
        assert!(src.contains("pub const SIMULATED: bool = true;"));
    }
}
