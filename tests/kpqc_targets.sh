#!/bin/bash
# Only for the optional CI job (.github/workflows/kpqc-e2e.yml) and development: PQ-Proof itself never builds or runs the code it checks.
# Pins (url, sha) must equal tools/make_kat_manifest.py SOURCES. Only versions published on GitHub are used:
# HAETAE 1.2.0 is only on the official Google Drive, so it is left out.
# rng.c (NIST AES-256-CTR DRBG) is linked in so the libraries export randombytes_init for the derand questions.
# Downloaded archives are untrusted: each is unpacked into a new empty folder with python zipfile or tar (zipfile drops absolute paths and '..').
set -euo pipefail
OUT=${1:?usage: bash tests/kpqc_targets.sh <new out dir> [downloaded archives ...]}
shift
HERE=$(cd "$(dirname "$0")" && pwd)
WRAP=$HERE/kpqc
CC=${CC:-cc}
NAMES="smaug-t-1.2.0 smaug-t-1.1.1 haetae-1.1.2 ntruplus-2026-01 aimer-3.0 pqclean"
url() {
  case $1 in
  smaug-t-1.2.0) echo https://raw.githubusercontent.com/CryptoLabInc/SMAUG-T/ae7197960f5097c96e3218013f5c28d33dc271d1/SMAUG-T.zip;;
  smaug-t-1.1.1) echo https://raw.githubusercontent.com/CryptoLabInc/SMAUG-T/bbc463cd788eae36c6d155cef667ac9dbd9054cd/SMAUG-T.zip;;
  haetae-1.1.2) echo https://raw.githubusercontent.com/CryptoLabInc/HAETAE/743c31df48183fc8c8a39a4f50a634da1c4af03a/HAETAE.zip;;
  ntruplus-2026-01) echo https://raw.githubusercontent.com/ntruplus/reference/7166f57807899de407458fa46ce8929ac6491903/NTRU+.zip;;
  aimer-3.0) echo https://raw.githubusercontent.com/samsungsds-opensource/AIMer/734cc76fa4695ca8c8eaa070508db8ff62205e68/AIMer.zip;;
  pqclean) echo https://github.com/PQClean/PQClean/archive/0586a824fc0d49df0b6b6e9179d8d15d06d0974f.tar.gz;;
  esac
}
sha() {
  case $1 in
  smaug-t-1.2.0) echo ccb58f42043296174e10fc7af520f0a49076d8c2245bd8e66d1b88bcae568c90;;
  smaug-t-1.1.1) echo d7213f1618282cbcb4090abe808a164f9689062f2b65b34fd86496b9923200d7;;
  haetae-1.1.2) echo 9b69afb55ed96a20d9626b3ea729c291f9e4bfd8d880b740fcb30f6955c4ca72;;
  ntruplus-2026-01) echo 44fa5b5b6edbb2849322f41e6b0e808874caa9f6efcaa83ba72dce0d47512615;;
  aimer-3.0) echo 4b67f9bd41005de6789bc24b86279f1c0ecf685b9de80397d8cb459bcd1bee81;;
  pqclean) echo 5269325009c2de0fa48750174ae5ed6bc47f9f1e8c16b1184c9d5d4a3e828e8e;;
  esac
}
sha256_of() { shasum -a 256 "$1" | awk '{print $1}'; }

mkdir "$OUT"
mkdir "$OUT/dl" "$OUT/src" "$OUT/lib" "$OUT/rsp" "$OUT/pqclean"
for f in "$@"; do
  h=$(sha256_of "$f") hit=
  for n in $NAMES; do [ "$h" = "$(sha "$n")" ] && hit=$n; done
  [ -n "$hit" ] || { echo "kpqc_targets.sh: $f is none of the pinned archives (sha256 $h)" >&2; exit 2; }
  mkdir -p "$OUT/dl/$hit"
  cp "$f" "$OUT/dl/$hit/archive"
done
for n in $NAMES; do
  if [ ! -e "$OUT/dl/$n/archive" ]; then
    mkdir -p "$OUT/dl/$n"
    curl -sSfL --retry 3 -o "$OUT/dl/$n/archive" "$(url "$n")"
  fi
  echo "$(sha "$n")  $OUT/dl/$n/archive" | shasum -a 256 -c - >/dev/null || { echo "kpqc_targets.sh: $n archive does not match its pinned SHA-256 (for a GitHub archive/<commit>.tar.gz, GitHub can regenerate the bytes: compare the unpacked files with a clone of that commit before you pin a new SHA-256)" >&2; exit 1; }
  mkdir "$OUT/src/$n"
  if [ "$n" = pqclean ]; then
    tar -xzf "$OUT/dl/$n/archive" -C "$OUT/src/$n" --strip-components=1
  else
    python3 -I -m zipfile -e "$OUT/dl/$n/archive" "$OUT/src/$n"
  fi
done

if [ "$(uname -s)" = Darwin ]; then
  ext=dylib
  OSSL=${OPENSSL_PREFIX:-$(brew --prefix openssl@3)}
  CRYPTO=(-I"$OSSL/include" -L"$OSSL/lib" -lcrypto)
else
  ext=so
  CRYPTO=(-lcrypto)
fi
# exports <file> <symbol...>: macOS -exported_symbols_list wants _names, GNU ld a version script
exports() {
  local f=$1; shift
  if [ "$ext" = dylib ]; then printf '_%s\n' "$@" > "$f"; else { printf '{ global: '; printf '%s; ' "$@"; printf 'local: *; };\n'; } > "$f"; fi
}
KEM_SYMS=(crypto_kem_keypair crypto_kem_enc crypto_kem_dec randombytes_init randombytes)
SIG_SYMS=(crypto_sign_keypair crypto_sign_signature crypto_sign crypto_sign_verify crypto_sign_open randombytes_init randombytes)
exports "$OUT/kem.exp" "${KEM_SYMS[@]}"
exports "$OUT/sign.exp" "${SIG_SYMS[@]}"
exports "$OUT/haetae.exp" "${SIG_SYMS[@]}" crypto_sign_keypair_internal crypto_sign_signature_internal crypto_sign_verify_internal
shlib() {
  local out=$1 exp=$2; shift 2
  if [ "$ext" = dylib ]; then
    "$CC" -O2 -fPIC -std=gnu11 -dynamiclib -Wl,-exported_symbols_list,"$exp" -install_name "@rpath/$(basename "$out")" -o "$out" "$@"
  else
    "$CC" -O2 -fPIC -std=gnu11 -shared -Wl,--version-script,"$exp" -Wl,--no-undefined -o "$out" "$@" -lm
  fi
  echo "kpqc_targets.sh: $out" >&2
}

for v in 1.2.0 1.1.1; do
  R=$OUT/src/smaug-t-$v/SMAUG-T-$v/reference_implementation
  mkdir "$OUT/lib/smaug-t-$v"
  for m in mode1 mode3 mode5 modet; do
    M=$(echo "$m" | tr '[:lower:]' '[:upper:]')
    shlib "$OUT/lib/smaug-t-$v/libsmaugt-$m.$ext" "$OUT/kem.exp" -DSMAUGT_CONFIG_MODE="SMAUGT_$M" -DWRAP_PREFIX="cryptolab_smaugt_${m}_" \
      -I"$R/include" -I"$R/kat" "$R"/src/{cbd,ciphertext,dg,hash,hwt,indcpa,kem,key,pack,packring,poly,toomcook,verify,fips202}.c \
      "$R/kat/rng.c" "$WRAP/nist_kem_wrap.c" "${CRYPTO[@]}"
  done
done
R=$OUT/src/smaug-t-1.2.0/SMAUG-T-1.2.0/reference_implementation
mkdir "$OUT/lib/wrong"
shlib "$OUT/lib/wrong/libsmaugt-mode3.$ext" "$OUT/kem.exp" -DSMAUGT_CONFIG_MODE=SMAUGT_MODE3 -DWRAP_PREFIX=cryptolab_smaugt_mode3_ \
  -DWRAP_PLANT_DEFECT -I"$R/include" -I"$R/kat" "$R"/src/{cbd,ciphertext,dg,hash,hwt,indcpa,kem,key,pack,packring,poly,toomcook,verify,fips202}.c \
  "$R/kat/rng.c" "$WRAP/nist_kem_wrap.c" "${CRYPTO[@]}"
# The reference KAT program writes its .req and .rsp into the cwd, so run it in its own empty folder.
mkdir "$OUT/rsp/genkat"
"$CC" -O2 -std=gnu11 -DSMAUGT_CONFIG_MODE=SMAUGT_MODE3 -I"$R/include" -I"$R/kat" -o "$OUT/rsp/genkat/PQCgenKAT_smaugt_mode3" \
  "$R"/src/{cbd,ciphertext,dg,hash,hwt,indcpa,kem,key,pack,packring,poly,toomcook,verify,fips202}.c "$R"/kat/{kat_kem,PQCgenKAT_kem,rng}.c "${CRYPTO[@]}"
(cd "$OUT/rsp/genkat" && ./PQCgenKAT_smaugt_mode3 > run.log 2>&1)
cp "$OUT/rsp/genkat/PQCkemKAT_smaugt_mode3.rsp" "$OUT/rsp/PQCkemKAT_smaugt_mode3.rsp"

R=$OUT/src/haetae-1.1.2/HAETAE-1.1.2/reference_implementation
mkdir "$OUT/lib/haetae-1.1.2"
for m in mode2 mode3 mode5; do
  M=$(echo "$m" | tr '[:lower:]' '[:upper:]')
  shlib "$OUT/lib/haetae-1.1.2/libhaetae-$m.$ext" "$OUT/haetae.exp" -DHAETAE_CONFIG_MODE="HAETAE_$M" -DWRAP_STYLE_HAETAE \
    -DWRAP_PREFIX="cryptolab_haetae_${m}_" -I"$R/include" -I"$R/kat" \
    "$R"/src/{decompose,encoding,fft,fixpoint,ntt,packing,poly,polyvec,polymat,polyfix,reduce,sampler,sign,fips202,symmetric-shake}.c \
    "$R/kat/rng.c" "$WRAP/nist_sign_wrap.c" "${CRYPTO[@]}"
done

mkdir "$OUT/lib/ntruplus-2026-01"
for n in 768 864 1152; do
  R=$OUT/src/ntruplus-2026-01/NTRU+$n
  shlib "$OUT/lib/ntruplus-2026-01/libntruplus-$n.$ext" "$OUT/kem.exp" -I"$R" \
    "$R"/{kem,poly,ntt,symmetric}.c "$R/fips202/fips202.c" "$R/kat/aes.c" "$R/kat/rng.c"
done

R=$OUT/src/aimer-3.0/Reference_Implementation  # AIMer 3.0: own aes.c; the reference code is little-endian only
mkdir "$OUT/lib/aimer-3.0"
for p in 128f 128s 192f 192s 256f 256s; do
  shlib "$OUT/lib/aimer-3.0/libaimer-$p.$ext" "$OUT/sign.exp" -I"$R" -DPARAMS="$p" -DWRAP_STYLE_AIMER -DWRAP_PREFIX="samsungsds_aimer_${p}_ref_" \
    "$R"/{aim3,field_common,hash,sign,tree}.c "$R/field${p%[fs]}.c" "$R"/common/{aes,fips202,rng}.c "$WRAP/nist_sign_wrap.c"
done

# PQClean ML-KEM-768 clean, built as pq-verify AUDITS.md does: no export list, pq-verify finds symbols by name
P=$OUT/src/pqclean
"$CC" -O2 -fPIC -shared -I"$P/common" -o "$OUT/pqclean/libpqclean_mlkem768.$ext" \
  "$P"/crypto_kem/ml-kem-768/clean/*.c "$P/common/fips202.c" "$P/common/randombytes.c"
echo "kpqc_targets.sh: $OUT/pqclean/libpqclean_mlkem768.$ext" >&2

echo "KPQC_LIBS=$OUT/lib"
echo "KPQC_RSP=$OUT/rsp/PQCkemKAT_smaugt_mode3.rsp"
echo "KPQC_PQCLEAN_LIB=$OUT/pqclean/libpqclean_mlkem768.$ext"
