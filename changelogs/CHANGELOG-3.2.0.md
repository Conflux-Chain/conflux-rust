## Mandatory Mainnet Upgrade

All mainnet node operators and mining pools should upgrade to v3.2.0 immediately. This release activates a hard fork at block height `162236200`. The activation height is already in the past, so nodes may reorganize recent blocks during recovery.

## Consensus Fix

* Require PoW nonces to fit in 64 bits for blocks at height `162236200` and above.

## Synchronization Improvements

* Skip requests and retries for block headers already marked invalid.
* Avoid disconnecting peers for certain requested headers that become invalid because of a known invalid dependency.
