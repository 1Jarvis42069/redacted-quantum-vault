// Round 7 (reviewer R7-S1-06): single shared vault program error table imported by CLI, MCP and site (apps/web/lib/v4-devnet.ts).
export const VAULT_ERROR_TEXT: Record<number, string> = {
  7: "The vault must keep one spare member beyond the approvals needed, so a lost device never freezes it",
  10: "That member key was already used",
  16: "Not a listed proposer",
  17: "A proposal is already open",
  31: "That program is not on the vault's allowed list",
  32: "This vault may not make that program-loader step: an upgrade, or a move of the vault program's own key, needs the governance vault; another program's key moves only to a live vault (tag 4) or to an outside wallet (tag 7); a swap route never names the loader, a ProgramData or a Buffer (LoaderDenied)",
  34: "Expired",
  36: "Member already approved",
  37: "Bad signature (wrong key)",
  39: "Not enough approvals yet",
  40: "Time-locked: wait for the time lock to pass",
  45: "A token account's owner or authority would change",
  47: "Too early to cancel: a proposal nobody approved can be cancelled once it is 2 minutes old, and once a member has approved, a cancel waits 1 hour so it can't race an approval",
  49: "This step is retired (for example the old handover steps 38-40): build it again with the current tools (governance-handover --step)",
  57: "The route pays less than the minimum the members approved",
  61: "Retired error code (PublicResidual): this vault program does not return it",
  63: "The swap delivered less to the vault than the route sent: nothing was moved",
  64: "That signature is a member's opening of a settings change that can still land, so its key is not retired yet",
  65: "This vault's id was made for another device: only the device that started the setup can create it",
  66: "It would take more out of a vault holding than the spend limit the members approved for it: nothing was moved",
  69: "The upgrade buffer's bytes do not match the hash the members approved: check the buffer and propose again",
  71: "It sent more of an asset than the proposal declared (or an asset it did not declare): nothing was moved. If closing or withdrawing wrapped SOL from a trading pocket and more wSOL arrived before execute, anyone can send wrapped SOL to the pocket or the vault, so revoking the trading key does not prevent this: cancel the proposal and re-propose",
  72: "Proposals run in order: this one waits behind the head of the line, which has to be executed or cleared first",
  73: "The head of the line is still open, so the line cannot move on",
  77: "That agent may not approve this: it is outside the agent's scope",
  78: "Retired error code (PrivatePaidElsewhere): this vault program does not return it",
  79: "A token program's Batch instruction cannot be a step: it runs several token instructions inside one call, past the checks between steps",
  80: "A token multisig cannot be used in a step: the vault would sign as one of its members",
  // GOV-POINTER.md: the governance pointer
  83: "The governance pointer passed is not the vault program's governance account",
  84: "Only the governance vault the governance pointer names may do this (or, to make the pointer, the program's upgrade key); it is checked again at execute, so a proposal finalized before the pointer moved cannot make a governance step while another vault governs; cancel it — after a hand-back it could run again while valid",
  85: "A governance handover names the governance vault itself as the new vault: name the new vault's settings",
  86: "A proposal may hold only one handover step (the governance pointer, a program key, a program upgrade or the pool's governance): propose each on its own",
};

// Every error of the program, in its own order (src/error.rs, 1..86; 61 and up are the upgraded program's): a number without a sentence above still gets its name.
export const VAULT_ERROR_NAMES = (
  "InvalidAccountOwner InvalidAccountType InvalidPda AlreadyInitialized HybridRemoved InvalidThreshold NoMargin InvalidMemberSet DuplicateLeaf LeafNotFresh "
  + "UnsupportedScheme InvalidProposers InvalidAllowlist DeniedProgram TimeLockOutOfRange NotProposer ProposalOpen StaleNonce BadValidity PayloadTooLarge BadOffset AlreadyFinalized "
  + "NotFinalized Incomplete MalformedPayload TrailingBytes DuplicateKey UnusedKey ForbiddenKey ForbiddenSigner NotAllowlisted LoaderDenied WritableProgram Expired BadSlot "
  + "AlreadyApproved BadSignature NonceMismatch BelowThreshold TimeLocked KeyMismatch WritableMismatch WrongRentRecipient VaultTampered TokenAuthorityChanged StakeAuthorityChanged "
  + "CancelTooEarly ConfigRentViolation RetiredInstruction UpgradeBufferAuthority WrongKind KeyCountExceeded MalformedData InvalidFlags MissingSignature BadIntent SlippageExceeded "
  + "BadFill FillDenied NotAnApproval PublicResidual UnsafeMint OutputShort StillCounts NotCreator SpendLimitExceeded BadLimit ConfidentialUnsupported "
  + "UpgradeBufferHash StaleEpoch DeclarationExceeded NotHead NotResolved VetoClosed NotVetoer InvalidScope AgentOutOfScope PrivatePaidElsewhere TokenBatch TokenMultisig PrivateInRetired PrivateOutRetired GovPointer NotGovernance HandoverToSelf OneHandoverStep"
).split(" ");

export const vaultErrorText = (n: number): string =>
  VAULT_ERROR_TEXT[n]
    ? `${VAULT_ERROR_TEXT[n]} (error ${n})`
    : VAULT_ERROR_NAMES[n - 1]
      ? `the program refused it: ${VAULT_ERROR_NAMES[n - 1]!.replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase()} (error ${n})`
      : `program error ${n}`;

export type VaultErrorEntry = { code: number; name: string; message: string };
/** Round 7 (reviewer S4-F10): canonical vault error registry (all program codes 1..N with name and plain recovery text). */
export function vaultErrorRegistry(): VaultErrorEntry[] {
  return VAULT_ERROR_NAMES.map((name, i) => ({ code: i + 1, name, message: vaultErrorText(i + 1) }));
}
