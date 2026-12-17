use k256::ecdsa::SigningKey;
use ed25519_dalek::SigningKey as EdKey;
use bitcoin::secp256k1::Message;
use schnorrkel::Keypair;
use solana_sdk::signature::{Keypair, Signer};
use p256::ecdsa::SigningKey as P256Key;
use sha2::Sha256;
use secp256k1_zkp::Generator;
pub(crate) use x25519_dalek::StaticSecret; // not ed25519_dalek
