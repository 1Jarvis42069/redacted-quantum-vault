/** A length of time in plain words: "none", "2 days", "1 hour", "90 seconds". Its own file so the v5 view
 *  does not load OpenProposal (and the swap libraries behind it) just to print a time. */
export const duration = (secs: number) => secs === 0 ? "none" : secs % 86_400 === 0 ? `${secs / 86_400} day${secs === 86_400 ? "" : "s"}` : secs % 3600 === 0 ? `${secs / 3600} hour${secs === 3600 ? "" : "s"}`
  : secs % 60 === 0 ? `${secs / 60} minute${secs === 60 ? "" : "s"}` : `${secs} seconds`;
