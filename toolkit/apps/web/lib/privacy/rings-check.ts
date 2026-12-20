/** Shape kept so an old proposal card can still name a spend it could not follow. Nothing on this site builds one. */
export type SpendCheck = {
  problems: string[];
  paid: { mint: string; amount: bigint; to: string }[];
  unaccounted: { mint: string; amount: bigint }[];
};
