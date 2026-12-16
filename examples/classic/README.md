# sealer (before)

A tiny sealer used by `prove.sh --selftest`. It wraps a data key for a recipient and signs the sealed record.
This is the version before the migration: RSA-OAEP key wrapping and ECDSA P-256 signatures, in Java and Python. Go (`tools/seal_key.go`) only wraps the data key, with X25519 key exchange: it signs nothing, so it carries no ECDSA and no RSA-OAEP.
Compare it with `../pqc`, the migrated version.

Written for this repository.
