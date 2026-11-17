//! v4 error codes (V4-DESIGN.md §2.10), surfaced as ProgramError::Custom(n).
use pinocchio::program_error::ProgramError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum VaultError {
    InvalidAccountOwner = 1,
    InvalidAccountType = 2,
    InvalidPda = 3,
    AlreadyInitialized = 4,
    HybridRemoved = 5,
    InvalidThreshold = 6,
    NoMargin = 7,
    InvalidMemberSet = 8,
    DuplicateLeaf = 9,
    LeafNotFresh = 10,
    UnsupportedScheme = 11,
    InvalidProposers = 12,
    InvalidAllowlist = 13,
    DeniedProgram = 14,
    TimeLockOutOfRange = 15,
    NotProposer = 16,
    ProposalOpen = 17,
    StaleNonce = 18,
    BadValidity = 19,
    PayloadTooLarge = 20,
    BadOffset = 21,
    AlreadyFinalized = 22,
    NotFinalized = 23,
    Incomplete = 24,
    MalformedPayload = 25,
    TrailingBytes = 26,
    DuplicateKey = 27,
    UnusedKey = 28,
    ForbiddenKey = 29,
    ForbiddenSigner = 30,
    NotAllowlisted = 31,
    LoaderDenied = 32,
    WritableProgram = 33,
    Expired = 34,
    BadSlot = 35,
    AlreadyApproved = 36,
    BadSignature = 37,
    NonceMismatch = 38,
    BelowThreshold = 39,
    TimeLocked = 40,
    KeyMismatch = 41,
    WritableMismatch = 42,
    WrongRentRecipient = 43,
    VaultTampered = 44,
    TokenAuthorityChanged = 45,
    StakeAuthorityChanged = 46,
    CancelTooEarly = 47,
    ConfigRentViolation = 48,
    RetiredInstruction = 49,
    UpgradeBufferAuthority = 50,
    WrongKind = 51,
    KeyCountExceeded = 52,
    MalformedData = 53,
    InvalidFlags = 54,
    MissingSignature = 55,
    BadIntent = 56,
    SlippageExceeded = 57,
    BadFill = 58,
    FillDenied = 59,
    NotAnApproval = 60,
    /// Swap intent version 2: a private side left more public than the terms allow (OUT_PRIVATE: any of the output;
    /// IN_PRIVATE: more of the input than was public before plus the unspent input).
    PublicResidual = 61,
    /// Swap intent version 2: a Token-2022 mint whose extensions the escrow model cannot honour (intent.rs check_mint_2022).
    UnsafeMint = 62,
    /// ExecuteIntent: the vault's public balance of the output rose by less than the escrow sent it (swap.rs `forwarded`).
    OutputShort = 63,
    /// Retire: the signature shown is a member's opening of a settings change (lib.rs, 20) that can still open. It is
    /// not turned into a key change.
    StillCounts = 64,
    /// CreateMultisig: the vault's id was not made for the device that pays (create_multisig.rs).
    NotCreator = 65,
    /// ExecuteExec: a vault holding (the vault's SOL, a token account it owns, a stake account it controls) lost more
    /// than the spend limit the members approved for it, or anything at all when they set none (execute.rs).
    SpendLimitExceeded = 66,
    /// Exec payload version 3: the spend-limit table is malformed (P15, payload.rs).
    BadLimit = 67,
    /// ExecuteExec: a vault token account the proposal writes holds a Token-2022 confidential balance, which the spend
    /// limits cannot measure; such an account cannot be written by a proposal (execute.rs `holding`).
    ConfidentialUnsupported = 68,
}

impl From<VaultError> for ProgramError {
    fn from(e: VaultError) -> Self {
        ProgramError::Custom(e as u32)
    }
}
