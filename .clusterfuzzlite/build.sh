#!/bin/bash -eu
export PYTHONPATH="$SRC/pqproof"
for fuzzer in "$SRC"/pqproof/tests/fuzz/*_fuzzer.py; do
  compile_python_fuzzer "$fuzzer"
done
