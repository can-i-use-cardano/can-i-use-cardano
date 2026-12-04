/**
 * The size budget for a case's label-867 metadatum (case-format.md, "Size"):
 * mainnet's maxTxSize of 16,384 bytes at epoch 671, less the 229 bytes of the
 * smallest carrying transaction that section describes. When mainnet's
 * maxTxSize changes, the budget is recomputed from it and the corpus
 * regenerated.
 */
export const MAX_TX_SIZE = 16_384;
export const CARRIER_OVERHEAD = 229;
export const METADATUM_BUDGET = MAX_TX_SIZE - CARRIER_OVERHEAD;
