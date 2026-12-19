# V3 Validator-Set Transition Journal

Status: durable evidence journal only. It does not activate validator sets or integrate with block consensus.

The SQLite journal stores sequential V3 validator-set transition proposals, their previous-set quorum signatures, and a SHA-256 hash chain over canonical records. On every append and recovery verification it replays the full history from an independently supplied initial epoch, validator key map, and initial validator-set hash. Each transition must advance exactly one epoch, verify under the prior set's 2f+1 quorum, and use a strictly increasing activation height.

The journal returns a history_head_hash. Operators must preserve that value outside the SQLite database in a separately reviewed offline configuration or signed operational record. A hash chain stored only beside the records cannot detect wholesale replacement of the database and recomputation of the chain. Supplying expected_history_head_hash during recovery detects rollback or replacement relative to the external pin.

The journal intentionally does not activate a validator set at its proposed height, decide governance or emergency revocation, change V2 genesis or recovery, alter block validation/finality/unlock, provide peer transport, or establish public-network readiness. It is a local persistence primitive for transition evidence, not a distributed consensus state machine or production security boundary.
