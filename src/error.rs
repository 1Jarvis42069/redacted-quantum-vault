//! v4 error codes (V4-DESIGN.md §2.10), surfaced as ProgramError::Custom(n).
use pinocchio::error::ProgramError;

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
    /// Retired with the Rings private sides (discriminant kept). No path returns this.
    PublicResidual = 61,
    /// Swap intent version 2: a Token-2022 mint whose extensions the escrow model cannot honour (intent.rs check_mint_2022).
    /// Also an execute leaving a transfer fee above 1000 bps on a mint the vault made or is fee-config authority of
    /// (owner 11-22 item 16).
    UnsafeMint = 62,
    /// ExecuteIntent: the vault's public balance of the output rose by less than the escrow sent it (swap.rs `forwarded`).
    OutputShort = 63,
    /// Retire: the signature shown is a member's opening of a settings change (lib.rs, 20) that can still open. It is
    /// not turned into a key change.
    StillCounts = 64,
    /// CreateMultisig5: the vault's id was not made for the device that pays (create5.rs; tag 3 is retired).
    NotCreator = 65,
    /// ExecuteExec: a vault holding (the vault's SOL, a token account it owns, a stake account it controls) lost more
    /// than the spend limit the members approved for it, or anything at all when they set none (execute.rs).
    SpendLimitExceeded = 66,
    /// Exec payload version 3: the spend-limit table is malformed (P15, payload.rs).
    BadLimit = 67,
    /// ExecuteExec: a vault token account the proposal writes holds a Token-2022 confidential balance, which the spend
    /// limits cannot measure; such an account cannot be written by a proposal (execute.rs `holding`).
    ConfidentialUnsupported = 68,
    /// A loader Upgrade lacks an approved buffer-content hash or its contents changed.
    UpgradeBufferHash = 69,
    /// v5: the proposal was admitted under another settings epoch than the config's (invariant 18).
    StaleEpoch = 70,
    /// v5 (1.11): measured outflow of an asset above its declared maximum, or of an undeclared asset.
    DeclarationExceeded = 71,
    /// v5 (2.1): a queue proposal executes only at idx = head.
    NotHead = 72,
    /// v5 Advance5 (1.8): the head is not resolved (or head = last + 1), so nothing would move.
    NotResolved = 73,
    /// v5 Veto5 (invariant 33): veto off (V = 0), or outside the window q <= now < unlock.
    VetoClosed = 74,
    /// v5 Veto5 (invariant 34): the seat is not a counting vetoer for this proposal.
    NotVetoer = 75,
    /// v5 (1.4, invariant 38): an agent scope record out of range (kinds, assets, maxima, budgets, period, extras).
    InvalidScope = 76,
    /// v5 Approve5 (1.12, invariant 26): an agent seat's approval outside its scope; refused, nothing changes.
    AgentOutOfScope = 77,
    /// Retired with the Rings IN_PRIVATE pre block (discriminant kept). No path returns this.
    PrivatePaidElsewhere = 78,
    /// A token program's Batch instruction (tag 255) as a step (audit r5, reviewer program M): it runs several token
    /// instructions inside one call, so the checks made between steps (and per-instruction rules such as P16) never see
    /// what it does in between.
    TokenBatch = 79,
    /// A token multisig account in a token-program step (audit r6, reviewer program M, reviewer M, reviewer program M): the vault
    /// can sign as one member of it, so what it signs there (minting, confidential minting, handing on an authority) is
    /// done by a key the program does not know as the vault's.
    TokenMultisig = 80,
    /// Intent v2 flag bit 4 (IN_PRIVATE), the retired Rings unshield side. Checked before bit 8 and before BadIntent,
    /// so a payload with both retired bits returns this, not PrivateOutRetired.
    PrivateInRetired = 81,
    /// Intent v2 flag bit 8 (OUT_PRIVATE), the retired Rings deposit side. Returned only when bit 4 is clear.
    PrivateOutRetired = 82,
    /// GOV-POINTER.md: the governance pointer passed is not GOV_POINTER, this program's, type 5 and full length.
    GovPointer = 83,
    /// GOV-POINTER.md: the signer is not the vault the pointer names for SetGovernance (InitGovernance: not the upgrade
    /// authority recorded in this program's ProgramData).
    NotGovernance = 84,
    /// DESIGN-HANDOVER-SIMPLE.md (V7 r4): SetGovernance to the vault that is governance now. (V7 r3: NoOffer, for the
    /// retired offer, accept, cancel and claim.)
    HandoverToSelf = 85,
    /// V7 r4b (reviewer H-F1, owner 12-13 "one at a time"): a proposal holds at most one handover or governance step:
    /// SetGovernance (37), any loader step (an upgrade or a key move) or the pool's handover shape (op 67).
    OneHandoverStep = 86,
}

impl From<VaultError> for ProgramError {
    fn from(e: VaultError) -> Self {
        ProgramError::Custom(e as u32)
    }
}
