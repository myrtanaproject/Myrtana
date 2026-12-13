# RFC test vectors used by the tests (sources: the owner's copies of the RFCs, 2026-11-17)

## RFC 8439, section 2.8.2 — AEAD_CHACHA20_POLY1305
Source: text of RFC 8439 (owner's file `cbd97ec9`). Verified with the cryptography library.

- key: 808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f
- nonce (constant 07000000 || iv 4041424344454647): 070000004041424344454647
- aad: 50515253c0c1c2c3c4c5c6c7
- plaintext (ASCII): Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.
- ciphertext: d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116
- tag: 1ae10b594f09e26a7e902ecbd0600691

## RFC 9180, appendix A.2.1 — DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, mode_base
Source: text of RFC 9180 (owner's file `3847b771`) and the JSON vectors (owner's file `533ee806`); the fields match.

- mode: 0
- kem_id: 32
- kdf_id: 1
- aead_id: 3
- info: 4f6465206f6e2061204772656369616e2055726e
- ikmE: 909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b
- pkEm: 1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a
- skEm: f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600
- ikmR: 1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df
- pkRm: 4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a
- skRm: 8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb
- enc: 1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a
- shared_secret: 0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7
- key_schedule_context: 00431df6cd95e11ff49d7013563baf7f11588c75a6611ee2a4404a49306ae4cfc5b69c5718a60cc5876c358d3f7fc31ddb598503f67be58ea1e798c0bb19eb9796
- secret: 5b9cd775e64b437a2335cf499361b2e0d5e444d5cb41a8a53336d8fe402282c6
- key: ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91
- base_nonce: 5c4d98150661b848853b547f
- exporter_secret: a3b010d4994890e2c6968a36f64470d3c824c8f5029942feb11e7a74b2921922

### Exports (exporter_context, L, exported_value)
- context: '', L: 32, value: 4bbd6243b8bb54cec311fac9df81841b6fd61f56538a775e7c80a9f40160606e
- context: '00', L: 32, value: 8c1df14732580e5501b00f82b10a1647b40713191b7c1240ac80e2b68808ba69
- context: '54657374436f6e74657874', L: 32, value: 5acb09211139c43b3090489a9da433e8a30ee7188ba8b0a9a1ccf0c229283e53

The encryption vectors of A.2.1.1 (257 records) are not part of the tests: our code does not use Seal from HPKE. The full JSON is the owner's file `533ee806`.

## RFC 5869, Appendix A.1 — HKDF-SHA256, Test Case 1 — basic

- hash: SHA-256
- IKM: 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b
- salt: 000102030405060708090a0b0c
- info: f0f1f2f3f4f5f6f7f8f9
- L: 42
- PRK: 077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5
- OKM: 3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865

## RFC 5869, Appendix A.2 — HKDF-SHA256, Test Case 2 — longer inputs/outputs

- hash: SHA-256
- IKM: 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f
- salt: 606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf
- info: b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff
- L: 82
- PRK: 06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244
- OKM: b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87

## RFC 5869, Appendix A.3 — HKDF-SHA256, Test Case 3 — zero-length salt/info

- hash: SHA-256
- IKM: 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b
- salt: 
- info: 
- L: 42
- PRK: 19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04
- OKM: 8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8
