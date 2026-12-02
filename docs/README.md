# docs

Protocol specification, threat model, and related documents for Myrtana.

- `protocol-v2.md` — the protocol v2 specification: packet formats, the signature rules, the key bundles and epochs, the contact introduction, the storage formulas, and the open questions.
- `threat-model-v1.md` — assets, adversaries, what is protected and what is not, and the accepted limitations of the first version.
- `integrity-layer-v1.md` — the integrity layer description.
- `vectors-*.md` and `vectors-safety-number-gen.py` — descriptions and the generator of the test vectors (RFC vectors, safety number, epoch chain, standard-library cross-checks).

Cryptographic checks are located in `crypto\v2`.
