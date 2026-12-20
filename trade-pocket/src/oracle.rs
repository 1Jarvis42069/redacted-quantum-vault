//! Price sources for the optional per-trade price check. One small trait, so the source can be swapped: a pocket
//! stores a `kind` byte per token and `read_price` dispatches on it. Kind 1 = Pyth pull oracle `PriceUpdateV2`
//! (owner: the Pyth Solana Receiver program). Every price is "quote units per whole token" in the SAME quote currency
//! for all of a pocket's feeds (USD for Pyth's `X/USD` feeds); the owner picks the feeds.
use pinocchio::{error::ProgramError, AccountView};

use crate::{key, owner_of, PocketError};

pub const FEED_NONE: u8 = 0;
pub const FEED_PYTH_V2: u8 = 1;

/// rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ (Pyth Solana Receiver).
pub const PYTH_RECEIVER: [u8; 32] = [
    12, 183, 250, 187, 82, 247, 166, 72, 187, 91, 49, 125, 154, 1, 139, 144, 87, 203, 2, 71, 116, 250, 254, 1, 230,
    196, 223, 152, 204, 56, 88, 129,
];
/// sha256("account:PriceUpdateV2")[..8], the Anchor account discriminator.
pub const PYTH_V2_DISC: [u8; 8] = [34, 241, 35, 99, 157, 126, 244, 205];

/// A price as the source gives it: `price × 10^expo` quote units per whole token, ± `conf × 10^expo`.
#[derive(Clone, Copy, Debug)]
pub struct Price {
    pub price: u64,
    pub conf: u64,
    pub expo: i32,
    pub publish_time: i64,
}

pub trait PriceSource {
    /// Read and authenticate a price account for `feed_id`. Freshness is checked by the caller (it owns the clock).
    fn read(account: &AccountView, feed_id: &[u8; 32]) -> Result<Price, ProgramError>;
}

/// Pyth `PriceUpdateV2` (Borsh, Anchor): disc [8], write_authority [32], verification_level (enum: Partial = 0 +
/// num_signatures u8, Full = 1), then PriceFeedMessage { feed_id [32], price i64, conf u64, exponent i32,
/// publish_time i64, prev_publish_time i64, ema_price i64, ema_conf u64 }, posted_slot u64. Only Full verification
/// is accepted, so the message always starts at byte 41. [checked 2026-12-11 against a live mainnet account: owner,
/// discriminator, level byte and field offsets]
pub struct PythV2;
const PY_VL: usize = 40;
const PY_FEED: usize = 41;
const PY_PRICE: usize = 73;
const PY_CONF: usize = 81;
const PY_EXPO: usize = 89;
const PY_TIME: usize = 93;
const PY_MIN_LEN: usize = 133;

impl PriceSource for PythV2 {
    fn read(a: &AccountView, feed_id: &[u8; 32]) -> Result<Price, ProgramError> {
        if owner_of(a) != &PYTH_RECEIVER {
            return Err(PocketError::OracleBad.into()); // guard: oracle-owner
        }
        let d = a.try_borrow()?;
        if d.len() < PY_MIN_LEN || d[..8] != PYTH_V2_DISC {
            return Err(PocketError::OracleBad.into()); // guard: oracle-disc
        }
        if d[PY_VL] != 1 {
            return Err(PocketError::OracleBad.into()); // guard: oracle-full
        }
        if &d[PY_FEED..PY_FEED + 32] != feed_id {
            return Err(PocketError::OracleBad.into()); // guard: oracle-feed-id
        }
        let price = i64::from_le_bytes(d[PY_PRICE..PY_PRICE + 8].try_into().unwrap());
        if price <= 0 {
            return Err(PocketError::OracleBad.into()); // guard: oracle-price-positive
        }
        Ok(Price {
            price: price as u64,
            conf: u64::from_le_bytes(d[PY_CONF..PY_CONF + 8].try_into().unwrap()),
            expo: i32::from_le_bytes(d[PY_EXPO..PY_EXPO + 4].try_into().unwrap()),
            publish_time: i64::from_le_bytes(d[PY_TIME..PY_TIME + 8].try_into().unwrap()),
        })
    }
}

/// Dispatch on the stored kind. A new source = a new kind + a new `PriceSource` impl (a program upgrade).
pub fn read_price(kind: u8, a: &AccountView, address: &[u8; 32], feed_id: &[u8; 32]) -> Result<Price, ProgramError> {
    if kind == FEED_NONE {
        return Err(PocketError::OracleMissing.into());
    }
    if key(a) != address {
        return Err(PocketError::OracleBad.into()); // guard: oracle-address
    }
    match kind {
        FEED_PYTH_V2 => PythV2::read(a, feed_id),
        _ => Err(PocketError::OracleMissing.into()),
    }
}

/// Value of `amount` base units (token with `decimals`) at `price × 10^expo` quote per whole token, in micro-quote
/// units (10^-6). `up` rounds up (used for what the pocket gives), else down (what it gets). None on overflow.
pub fn value_micro(amount: u64, price: u64, expo: i32, decimals: u8, up: bool) -> Option<u128> {
    let v = (amount as u128).checked_mul(price as u128)?;
    let e = expo + 6 - decimals as i32;
    if e >= 0 {
        return v.checked_mul(10u128.checked_pow(e as u32)?);
    }
    let Some(d) = 10u128.checked_pow((-e) as u32) else {
        return Some(if up && v > 0 { 1 } else { 0 });
    };
    Some(if up { v.div_ceil(d) } else { v / d })
}
