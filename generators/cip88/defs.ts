/**
 * The shapes of the declarative case list. Adding a case is adding one entry
 * to the list in validate-cases.ts or sequence-cases.ts.
 */
import type { Node } from './cbor-writer.js';
import type { RegSpec } from './build.js';
import type { KeyRing, TestKey } from './keys.js';

/** What a mutation can use besides the tree it changes. */
export interface MutationContext {
  /** The case's key ring; every label used through it is listed in the case's fixture. */
  ring: KeyRing;
  /** The spec the base was built from, for mutations that rebuild from a changed spec. */
  base: RegSpec;
  /** Builds and signs a registration from a spec, with the case's ring. */
  build(spec: RegSpec): Node;
  /** Signs every signature node of `tree` over the message its mode names (build.ts, `signTree`). */
  sign(tree: Node): void;
  key(label: string): TestKey;
}

/**
 * A base case: a valid registration built directly from a spec. The bases
 * every combination needs are listed first; the others are valid variants that
 * show no `permitted` or `ignored` rule, so they have no target.
 */
export interface BaseDef {
  /** `<group>/<name>`, without the `cip88/` prefix. */
  id: string;
  question: string;
  spec: RegSpec;
}

/** A mutation case: one change to a base, targeting one rule. */
export interface MutationDef {
  id: string;
  question: string;
  /** The base's id, `<group>/<name>`. */
  base: string;
  target: string;
  /** One sentence: what was changed. */
  mutation: string;
  /** Changes `tree` in place, or returns a replacement tree. */
  apply: (tree: Node, m: MutationContext) => Node | void;
  /** Registrations judged before the case's step; they must all be valid. */
  prior?: RegSpec[];
}

export interface SequenceStepDef {
  spec: RegSpec;
  /** Changes the built step, as a mutation does; the step is signed again afterwards. */
  apply?: (tree: Node, m: MutationContext) => Node | void;
  at?: { blockHeight: number; blockIndex: number; slot: number };
  /** `valid`, or the id of the rule the reference must stop at. */
  expect: string;
}

export interface SequenceDef {
  id: string;
  question: string;
  target: string;
  steps: SequenceStepDef[];
}
