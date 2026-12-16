# sealer (after)

The migrated version of `../classic`. Key wrapping uses ML-KEM-768 with AES-256-GCM, and signatures use ML-DSA-65. The Go file (`tools/seal_key.go`) again only wraps the data key, here with ML-KEM-768; it signs nothing, so no ML-DSA appears there.
Java needs JDK 24 or later (built-in ML-KEM and ML-DSA). Python needs pyca/cryptography 48 or later on OpenSSL 3.5 or later. Go needs Go 1.24 or later (`crypto/mlkem`).

Written for this repository.
