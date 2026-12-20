import { add, cube, div2exp, halve, sub } from "./field.ts";
import { KB_BEGIN, KB_END, KB_PART } from "./kb.ts";

export const WIDTH = 24;
export const DIGEST = 9;
const HF = 6;
const PR = 46;
const ROUNDS = HF + PR + HF;

function applyMat4(x: number[]): void {
  const t01 = add(x[0]!, x[1]!);
  const t23 = add(x[2]!, x[3]!);
  const t0123 = add(t01, t23);
  const t01123 = add(t0123, x[1]!);
  const t01233 = add(t0123, x[3]!);
  const x0 = x[0]!;
  const x2 = x[2]!;
  x[3] = add(t01233, add(x0, x0));
  x[1] = add(t01123, add(x2, x2));
  x[0] = add(t01123, t01);
  x[2] = add(t01233, t23);
}

/** External linear layer: MDSMat4 on each chunk of 4, then the light outer sums. */
function externalLinear(state: number[]): void {
  for (let i = 0; i < WIDTH; i += 4) {
    const chunk = [state[i]!, state[i + 1]!, state[i + 2]!, state[i + 3]!];
    applyMat4(chunk);
    state[i] = chunk[0]!; state[i + 1] = chunk[1]!; state[i + 2] = chunk[2]!; state[i + 3] = chunk[3]!;
  }
  const sums = [0, 0, 0, 0];
  for (let j = 0; j < WIDTH; j += 4) for (let k = 0; k < 4; k++) sums[k] = add(sums[k]!, state[j + k]!);
  for (let i = 0; i < WIDTH; i++) state[i] = add(state[i]!, sums[i % 4]!);
}

/** KoalaBear width-24 internal layer: (1 + diag(V)) after the state[0] rewrite. */
function internalLinear(state: number[]): void {
  let part = 0;
  for (let i = 1; i < WIDTH; i++) part = add(part, state[i]!);
  const full = add(part, state[0]!);
  state[0] = sub(part, state[0]!);
  const sum = full;
  const x = state;
  x[1] = add(x[1]!, sum);
  x[2] = add(add(x[2]!, x[2]!), sum);
  x[3] = add(halve(x[3]!), sum);
  x[4] = add(sum, add(add(x[4]!, x[4]!), x[4]!));
  x[5] = add(sum, add(add(x[5]!, x[5]!), add(x[5]!, x[5]!)));
  x[6] = sub(sum, halve(x[6]!));
  x[7] = sub(sum, add(add(x[7]!, x[7]!), x[7]!));
  x[8] = sub(sum, add(add(x[8]!, x[8]!), add(x[8]!, x[8]!)));
  x[9] = add(div2exp(x[9]!, 8), sum);
  x[10] = add(div2exp(x[10]!, 2), sum);
  x[11] = add(div2exp(x[11]!, 3), sum);
  x[12] = add(div2exp(x[12]!, 4), sum);
  x[13] = add(div2exp(x[13]!, 5), sum);
  x[14] = add(div2exp(x[14]!, 6), sum);
  x[15] = add(div2exp(x[15]!, 24), sum);
  x[16] = sub(sum, div2exp(x[16]!, 8));
  x[17] = sub(sum, div2exp(x[17]!, 3));
  x[18] = sub(sum, div2exp(x[18]!, 4));
  x[19] = sub(sum, div2exp(x[19]!, 5));
  x[20] = sub(sum, div2exp(x[20]!, 6));
  x[21] = sub(sum, div2exp(x[21]!, 7));
  x[22] = sub(sum, div2exp(x[22]!, 9));
  x[23] = sub(sum, div2exp(x[23]!, 24));
}

/** Statement permutation: first external round linear-layers before the round constants. Degree-3 sbox. */
export function permute(input: readonly number[]): number[] {
  let s = input.slice();
  for (let j = 0; j < ROUNDS; j++) {
    const u = s.slice();
    if (j === 0) externalLinear(u);
    if (j < HF || j >= HF + PR) {
      const rc = j < HF ? KB_BEGIN[j]! : KB_END[j - HF - PR]!;
      for (let k = 0; k < WIDTH; k++) u[k] = cube(add(u[k]!, rc[k]!));
      externalLinear(u);
    } else {
      u[0] = cube(add(u[0]!, KB_PART[j - HF]!));
      internalLinear(u);
    }
    s = u;
  }
  return s;
}

/** Domain tags: 1 ak, 2 nullifier, 3 t, 4 preimage, 5 note commitment. */
export function tag(block: number): number {
  if (block === 0) return 1;
  if (block === 1) return 2;
  if (block === 2) return 3;
  if (block === 3) return 4;
  if (block === 4 || block === 5) return 5;
  return 16 + (block - 6);
}

function absorb(block: number, left: readonly number[], right: readonly number[]): number[] {
  const s = new Array<number>(WIDTH).fill(0);
  for (let i = 0; i < DIGEST; i++) {
    s[i] = left[i]!;
    s[DIGEST + i] = right[i]!;
  }
  s[2 * DIGEST] = tag(block);
  return permute(s).slice(0, DIGEST);
}

export function compress(block: number, left: readonly number[], right: readonly number[]): number[] {
  return absorb(block, left, right);
}

export function valueVec(value: bigint): number[] {
  const out = new Array<number>(DIGEST).fill(0);
  for (let j = 0; j < 4; j++) out[j] = Number((value >> BigInt(16 * j)) & 0xffffn);
  return out;
}

const ZEROS = new Array<number>(DIGEST).fill(0);

export function nullifier(nk: readonly number[]): number[] {
  return compress(1, nk, ZEROS);
}

/** The value-free half of a note. A deposit (op 53) sends this; the program adds the amount itself. */
export function notePre(sk: readonly number[], nk: readonly number[], r: readonly number[]): number[] {
  return compress(3, compress(0, sk, ZEROS), compress(2, nk, r));
}

/** `commit_note(pre, amount)`, the leaf op 53 computes from the lamports it receives. */
export function commitPre(pre: readonly number[], value: bigint): number[] {
  return compress(5, pre, valueVec(value));
}

export function leaf(sk: readonly number[], nk: readonly number[], r: readonly number[], value: bigint): number[] {
  return commitPre(notePre(sk, nk, r), value);
}
