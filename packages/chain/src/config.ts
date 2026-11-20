/**
 * Network configuration. Everything that differs between the local devnet and
 * Stagenet lives here, including the PROOF-SERVER SPLIT (see README "Proof
 * servers"):
 *
 *   proofServers.contract    proves contract circuits (ZKIR 3.1). 9.0.0-rc.8.
 *   proofServers.walletDust  proves the wallet's own DUST-spend proofs.
 *                            Stagenet (node 2.0.0) rejects rc.8 DUST proofs with
 *                            170 InvalidDustSpendProof; 9.0.0-rc.5 is accepted.
 *
 *   wallet                   'facade'     = wallet-sdk 2.0.0-rc.0 in process.
 *                            'beta2-shim' = TEMPORARY: wallet-sdk 2.0.0-beta.2
 *                            in shims/stagenet-beta2, because rc.0 cannot sync
 *                            unshielded balances against the Stagenet indexer.
 *
 * Every field can be overridden from the environment (MN_* names below).
 */
export type NetworkName = 'local' | 'stagenet';
export type WalletBackend = 'facade' | 'beta2-shim';

export interface NetworkConfig {
  readonly name: NetworkName;
  readonly networkId: string;
  readonly indexerHttp: string;
  readonly indexerWs: string;
  readonly nodeRpc: string;
  readonly proofServers: { readonly contract: string; readonly walletDust: string };
  readonly wallet: WalletBackend;
  readonly shimUrl: string;
}

const DEFAULTS: Record<NetworkName, NetworkConfig> = {
  local: {
    name: 'local',
    networkId: 'undeployed',
    indexerHttp: 'http://localhost:8088/api/v4/graphql',
    indexerWs: 'ws://localhost:8088/api/v4/graphql/ws',
    nodeRpc: 'ws://localhost:9944',
    proofServers: { contract: 'http://localhost:6300', walletDust: 'http://localhost:6300' },
    wallet: 'facade',
    shimUrl: '',
  },
  stagenet: {
    name: 'stagenet',
    networkId: 'stagenet',
    indexerHttp: 'https://indexer.stagenet.shielded.tools/api/v4/graphql',
    indexerWs: 'wss://indexer.stagenet.shielded.tools/api/v4/graphql/ws',
    nodeRpc: 'wss://rpc.stagenet.shielded.tools',
    proofServers: { contract: 'http://localhost:6300', walletDust: 'http://localhost:6310' },
    wallet: 'beta2-shim',
    shimUrl: 'http://127.0.0.1:7340',
  },
};

export function networkConfig(name: NetworkName = (process.env.MN_NETWORK ?? 'local') as NetworkName): NetworkConfig {
  const d = DEFAULTS[name];
  if (!d) throw new Error(`unknown network ${name}; expected one of ${Object.keys(DEFAULTS).join(', ')}`);
  const e = process.env;
  return {
    name,
    networkId: e.MN_NETWORK_ID ?? d.networkId,
    indexerHttp: e.MN_INDEXER_HTTP ?? d.indexerHttp,
    indexerWs: e.MN_INDEXER_WS ?? d.indexerWs,
    nodeRpc: e.MN_NODE_RPC ?? d.nodeRpc,
    proofServers: {
      contract: e.MN_PROOF_SERVER ?? d.proofServers.contract,
      walletDust: e.MN_WALLET_PROOF_SERVER ?? d.proofServers.walletDust,
    },
    wallet: (e.MN_WALLET_BACKEND as WalletBackend | undefined) ?? d.wallet,
    shimUrl: e.MN_SHIM_URL ?? d.shimUrl,
  };
}
