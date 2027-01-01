# Node Configuration

The Conflux node configuration file is a TOML file. You can modify this file to configure the node's behavior.

The official documentation provides an [introduction to the main configuration options](https://doc.confluxnetwork.org/docs/general/run-a-node/advanced-topics/node-configuration), where you can find the most commonly used configuration options along with their descriptions.

In the `run` directory of this repository, there is a default configuration file, usually named `hydra.toml` (for mainnet) or `testnet.toml` (for testnet). This file contains almost all available configuration options with comments. You can modify this file to configure your node.

The configuration file path can be specified using the command-line parameter `--config`, for example:

```shell
./conflux --config /path/to/your/config.toml
```

## Pause, resume or transfer PoS voting

An active voter with its current signing history needs no migration.
Run the commands on the node you intend to control. They use the local RPC
endpoint at `http://localhost:12539`. Append `--url http://127.0.0.1:PORT`
with your local port if it differs.

| Operation | Command |
| --- | --- |
| Check whether voting is enabled | `./conflux rpc local pos voting_status` |
| Stop voting and export signing history | `./conflux rpc local pos stop_voting` |
| Resume after a stop or take over from another node | `./conflux rpc local pos start_voting` |
| Enable voting with the current local history and no pending handoff | `./conflux rpc local pos start_voting --initialize` |

**Keep only one voter active per validator.** Before starting a standby with
the same validator keys, set `pos_started_as_voter = false` in its TOML file.
The default is `true`. Let it sync and check that voting is disabled.

1. Run `stop_voting` on the current voter. Require a successful command,
   `voting_status` of `false`, and a fresh `pos_db/secure_storage.json.save`.
   Leave `secure_storage.json.stopped` on that node across restarts.
2. To resume on the same node, leave the export in place. To switch nodes,
   securely move only the fresh `.save` file to the standby's corresponding
   path. Do not overwrite a pending handoff. For custom storage, resolve
   `consensus.safety_rules.backend.path` against `base.data_dir` in the PoS
   YAML if relative. Replace the file extension with `.json.save`.
3. Run `start_voting` **without `--initialize`** on the chosen node, even
   after an epoch change. Check for `true` there and `false` on the old node
   if switching. Status reports local enablement. Check signatures in
   committed PoS blocks for actual participation when in the committee.

A promoted standby configured with `pos_started_as_voter = false` starts
disabled again after a restart. Use `--initialize` only if it still holds
the latest active history and has no pending handoff. To switch back,
repeat the transfer with a fresh export from the current voter.

If a command fails, keep other voters disabled. A failed stop can leave the
process stopped without a durable export. Check the files and error before
restarting. If the receiving node is behind, let it catch up and retry
`start_voting` without flags. An interrupted restore may leave the latest
history in `.stopped`. Never delete it or use an old backup to bypass recovery.

## Enable all CIPs in private network

As the Conflux network evolves, we introduce new features, fix bugs, and improve network performance through hard forks. Any changes involving consensus rule modifications are introduced via [CIPs (Conflux Improvement Proposals)](https://github.com/conflux-chain/cips), and each hard fork may include one or more CIPs.

For a complete list of historically activated CIPs, refer to [this page](https://github.com/conflux-chain/cips?tab=readme-ov-file#activated). The list of all past hard forks can be found [here](https://github.com/conflux-chain/cips?tab=readme-ov-file#list-of-hardforks).

Typically, node operators do not need to manually configure hard fork settings, as the upgrade heights for both the mainnet and testnet are fixed and hardcoded in the released Conflux node binaries. However, if you are setting up a [private network](https://doc.confluxnetwork.org/docs/general/run-a-node/advanced-topics/running-independent-chain), you may need to specify the activation height for each CIP according to your requirements.

Most requirements for running a private network are to run an environment that includes all the latest features. Due to the peculiarities of the genesis block, features added by CIP cannot be activated in the genesis block. Therefore, the most common and simplest approach is to activate all features in the block immediately following the genesis block.

```toml
default_transition_time = 1
# cip1559 needs to be activated after the pos_reference_enable_height
pos_reference_enable_height = 1
```

This configuration will activate all implemented features at the first block after the genesis block.

More precise control over the activation timing of each feature is mainly used for code integration testing. If you are absolutely certain that you need to use this feature, please read [CIP configuration](./cips-configuration.md).
