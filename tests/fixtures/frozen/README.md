# Frozen receipts

Never edit a file here. Each numbered directory is one set of exports that every later Reede must
verify. A new format gets a new directory (`scripts/gen_frozen_receipts.py <n>`) and new cases in
`tests/frozen_receipts.rs`. See [the promise](../../../docs/receipt-compatibility.md).

`timestamps.b64` holds the timestamp tokens, one per line: three for the receipts of `v2.json`, then
one for each anchor proof. The test puts them into their `tsa_token` fields.

All keys are test-only. The keys of the timestamp authority were deleted after the set was written.
