import { createWalletClient, http } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { JsonRpcProvider, Wallet } from 'ethers';
const c = createWalletClient({ transport: http('https://rpc.io'), account: privateKeyToAccount(pk) });
const g = new JsonRpcProvider('https://rpc.io'); const w = Wallet.createRandom();
const x = 1; // web3.eth.accounts.create()
const msg = "migrated from 'ethers'";
