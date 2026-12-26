# Conformance vectors

`vectors.tsv.gz` holds test vectors of third parties, converted to a compact format by `convert.py` and executed by
`StandardVectorsTests` through the public API of the library, on every target framework:

- [Project Wycheproof](https://github.com/C2SP/wycheproof), Copyright Google LLC and contributors, Apache License 2.0
  (commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`).
- [NIST ACVP server](https://github.com/usnistgov/ACVP-Server), `ML-DSA-sigVer-FIPS204` and `SLH-DSA-sigVer-FIPS205`.

They include malformed keys, signatures and ciphertexts that must be rejected. The committed file has a selection of 5,826
vectors, with at most 12 of each kind (same file, expected result and flags). To run all of them (21,424), generate the
file again with `--all`:

```
git clone https://github.com/C2SP/wycheproof
git clone https://github.com/usnistgov/ACVP-Server
python convert.py wycheproof ACVP-Server vectors.tsv.gz --all
dotnet test --filter StandardVectorsTests
```
