//! Adapters for the vault's existing byte-array addresses and rent calculation.
use pinocchio::{AccountView, Address};
pub type Pubkey = [u8; 32];

/// `Address` is transparent over `[u8; 32]`; retain the vault's wire-format keys.
#[inline(always)]
pub fn address_ref(key: &Pubkey) -> &Address {
    // SAFETY: Address is repr(transparent), with no additional validity constraints.
    unsafe { &*(key as *const Pubkey as *const Address) }
}

pub trait AccountInfoExt {
    fn owner_bytes(&self) -> &Pubkey;
}
impl AccountInfoExt for AccountView {
    #[inline(always)]
    fn owner_bytes(&self) -> &Pubkey {
        // SAFETY: handlers only inspect owners while no reference-changing assign is performed.
        unsafe { self.owner() }.as_array()
    }
}

pub fn find_program_address(seeds: &[&[u8]], program_id: &Pubkey) -> (Pubkey, u8) {
    let (address, bump) = Address::find_program_address(seeds, address_ref(program_id));
    (address.to_bytes(), bump)
}

pub fn sol_log_data(data: &[&[u8]]) {
    #[cfg(target_os = "solana")]
    unsafe { pinocchio::syscalls::sol_log_data(data.as_ptr() as *const u8, data.len() as u64) };
    #[cfg(not(target_os = "solana"))]
    core::hint::black_box(data);
}

// Pinocchio 0.10's Rent adds argument validation. Keep the 0.7 representation and arithmetic:
// this migration must not add a new check or change the rent thresholds the vault enforces.
#[repr(C)]
#[derive(Clone, Debug, Default)]
pub struct Rent {
    pub lamports_per_byte_year: u64,
    pub exemption_threshold: f64,
    pub burn_percent: u8,
}
impl Rent {
    #[inline]
    pub fn minimum_balance(&self, data_len: usize) -> u64 {
        let bytes = data_len as u64;
        if u64::from_le_bytes(self.exemption_threshold.to_le_bytes()) == 4611686018427387904 {
            ((128 + bytes) * self.lamports_per_byte_year) * 2
        } else if u64::from_le_bytes(self.exemption_threshold.to_le_bytes()) == 0x3FF0000000000000 {
            (128 + bytes) * self.lamports_per_byte_year
        } else {
            (((128 + bytes) * self.lamports_per_byte_year) as f64 * self.exemption_threshold) as u64
        }
    }
}
impl pinocchio::sysvars::Sysvar for Rent {
    fn get() -> Result<Self, pinocchio::error::ProgramError> {
        let mut var = Self::default();
        let var_addr = &mut var as *mut Self as *mut u8;
        #[cfg(target_os = "solana")]
        #[allow(deprecated)]
        let result = unsafe { pinocchio::syscalls::sol_get_rent_sysvar(var_addr) };
        #[cfg(not(target_os = "solana"))]
        let result = core::hint::black_box(var_addr as *const _ as u64);
        match result {
            pinocchio::SUCCESS => Ok(var),
            error => Err(error.into()),
        }
    }
}
