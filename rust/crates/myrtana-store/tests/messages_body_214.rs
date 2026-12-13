//! Task 214 (step 4.5, messages): the `messages.body` blob written by `WriteTx::messages_put`
//! against the Python reference vectors (`storage.messages_body_encrypt`), the AAD binding
//! (contact_ik + msg_id + direction), and the text-length / UTF-8 refusals (no row is left).
//! KEK = [0x42]*32, contact_ik = [0x31]*32, msg_id = [0x01]*16, nonce = 0x01..0x0c.

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_crypto::keystore::messages_key;
use myrtana_crypto::{CryptoError, Key32, aead};
use myrtana_store::mac::{MessageDirection, MessageStatus};
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, WriteStore, with_write_transaction,
};
use myrtana_store::{__create_keystore_with_kek, StoreError};
use rusqlite::{Connection, OpenFlags};

const SALT: [u8; SALT_LEN] = [9; SALT_LEN];
const IK: [u8; 32] = [0x31; 32];
const MSG: [u8; 16] = [0x01; 16];
const NONCE: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
const ERR_RANGE: &str = "message text: 1..4096 bytes of UTF-8";
const ERR_UTF8: &str = "message text: not UTF-8";

// Python vectors (t214_vectors.json, checked against the reference implementation).
const K_BODY: &str = "2be397f322cdf887dc4c59be74fcfa4bcbba75b770d766790af0d4801b4c3d09";
const AAD_IN: &str = "313131313131313131313131313131313131313131313131313131313131313101010101010101010101010101010101494e";
const AAD_OUT: &str = "3131313131313131313131313131313131313131313131313131313131313131010101010101010101010101010101014f5554";
const IN_LEN1: &str = "0102030405060708090a0b0cf7dd4e0a546dfa9a7e5ce5cbc77643f717";
const OUT_LEN1: &str = "0102030405060708090a0b0cf76d93befe98ba2af59b0945292358df41";
const IN_LEN4096: &str = concat!(
    "0102030405060708090a0b0c96f47b14b0a64333ea71adab41afd361d8ec585d3dafab171f90c9928462c38b742e41c1",
    "bc41dd873e183ffbef7ae516a0ac739e2afb6278f3f469f249cab7b110b22b40493bc01e5825a9e8b4b8c00a038016b7",
    "5a7913a0d524ebde574b5f5db2f3595d96bedafb5be1e504dd1311ea06289a0e984a895d71694b8e31a42c2b1adc776b",
    "c6b5b0cf00f0af15e601105884c48038f2d3bb4c80fab4862a1b31f6b4cb971fa13a13f032d752ff23fb66509dc13e39",
    "64b242e64b5b816d5adb143326c29a484f216c2704379a4cb2ac8d64b012ee3a108fa90670978cb7a93aa39e4ae584ca",
    "3364dc3983a45769b0d0a26c636725955ee8ed554e201773f2cfb17cbfd9beaf9213bf5421ede5b9f0b06601ab895272",
    "37016f5df64455f00da54304cf23e82b74284fcb40def2dab99cf8a05207acdb3a15b98e2b012651cf6cade2f8a493c1",
    "85d20202c5ec55792a1a96ce333c50e04a0fd9c6bcba281715887496becb3269b135f1069fd74923a2da267f6136ad7c",
    "53b57512374a24df50ca4292ca1f772e9262cbb7ae7d8c8b63bbeece0d636753e6974c02323cb17f9d069eb03fb72201",
    "e7afc2a4d8790534a85ef9e42f647cefa876019bbadd3d11e548468f98ade92416fe1b39356bd35d3ea8b3e29b9de4de",
    "2f8849325881713625e59d055bf775148278afc501fc287cb5dd5d7e3dedc87413104b25bdcbacdc3f7147b3746e588a",
    "e39a5ceba1164e24795eaf2a797fa6034797be40be27983a297705279f5fd5291ad29915962ce5442b539b1502a0be79",
    "bf4ca5fc154110f94362b1fca0adf3deb5104547e354264278ed7441000b5ecda95baf1ef8fc6417eb7d6d55a188097b",
    "f69c0d2470ba0be3ed0f8dc7f22310f259a2322836c4aba28ad81af515ece249590b420c8275fd5c1c3cfda9b397c865",
    "76e4edeb41a584b601ddebccefbe1b290281efcc81c7f75b06ce255b8c41833cc6a54d43d6f35f1a04d91547623d0863",
    "fc4d16b41dfb7e90d59c2f55100ba22066f3bd2caeb764cf7c105385518cf3901dcbd6f4a9db61e2e98482a891a1c4c0",
    "fae4bae30eca9889840aa26128b10d62a5dc01c732ab8927fe560dd74f49ec3279121d67786736df120cbbe88ee83824",
    "912c85478cbb8627f2ec3560ec5d0c39396310fcfb4df0286f746a633c19402966b0bd1dcf606a8b377b975c0f0af445",
    "49cd3045af808e4f57a573818b17a4ae80b39585b9b88ed5dae85469dc916be74a9ecd5e0e5ce2f91bb32d8526289ec1",
    "2b754580051db09cd609e3bf745671c64c4cb7e63f60423bddcbafcc71af202a4f70abc6d717437cb97892b11c4408e8",
    "c43eebe26dfac28baed001eecf565ceb38175c3b6814b2b8a04b6722d6df4da3a77323112e9086e932e50f10ab9bfe01",
    "91ad6cb49c02e901a78ffabb5f40f692e28f2a15db449022e0930402a796d9b891c6a00b8ee2d5954d730816ceb87d2b",
    "75eb04d231a043a111ed8ec50040d9107a50ddb425225850762d7bff0ce0a5b57fa8bd8a3972fbdec07f952b6f7f8b8f",
    "69db52024fa851f5946c9016f063e13ed7c13794a23c3111054330e60987173b301a20e2e453c52676bf48a3c1bfeabe",
    "2f9f13278403ab01f66690a2ac1272a48001bf4c0e9b535e6fff9ef3c51725cbc85728bf59a5186d8723e8912eefa760",
    "66aa59914da49c9f40d6ebcb646e3b8326e1aaf1cca4e45aa2aefecda25f8cd95ade6d566b1e6d9fa45431c2dabe42db",
    "da4c2e9eead8a97d9502b9053e2f7f5f3ed4282ebe87c2eb16fa0458525528a3d5bdb297687a901da4ca26bab96a57ce",
    "b41d8f66da34de30036a39897e73b29deefff7da92a0d102ebe2951354d48b451518c9d48b0fc3c9c6e8d870d718c6d1",
    "c73506d799149a9c89f263a72898ca927fdbca4d4c7c458e5fdfd3d124e2a6ae2a579241430011796db6620427703d2a",
    "19bba0dc8c34668978c3dd4d7049588c5aec7d07a16159fa4360036ced7600ae5127b30c39e08cdcdfa177dc89c31aba",
    "52045e38635566675691c88ddc0468a3a75ba50fff29134301237d7aa7e062a8e62a8e0883e4289311d1874f120fb68a",
    "9508a3ff84d80fec0629a12ced3ff66da9944430e08329f28b4ae30599355023ce24b1b684c6088418dc6291ba581d69",
    "136f157c749acb5c645b33db0d71f59208777a99cfc0548379500c99d9f01f5ccd4bf7b3878b45ed833d09f9a34f98f0",
    "65880e3158ef4aedcd4e5b5f8cf7078d36ea11fe543b9738fbb398e8aa2523a205ceea8ba6db6e031809b7de1bbe1c2e",
    "d9d3fa22ff8275bcfa36b61adaa3b5978c2f008a4262a54fd3a6b2ea5c54966b8ba10b6a94ccdb2fd3bf0d745b4cdb70",
    "8783b7cf9af557c814e932188b8f77ac4c3876dbf8af1dc9508879e04c1a168c4c2ede980344b81cb4094cd132f30a4f",
    "116c43fda01ce7e5eecc71aa0501d8e6b6bbbc6583922424f11ab8c0e8c7a27197e8c1850bbb266768846c30889f1194",
    "2ef4414f926bb8b13ec828baea1c6b775be888a4c65bc4e1236821896da3ec3ff6ae0726ccf158bfd48415e28a74fca8",
    "171e172ab471207d0e5a89bcd667d912eb623ecc76392d1fd5b854fad18b7567e699803100fcbb454707ca2494235a3a",
    "df12a88c882a4e514eea01fce4034f61f7e2aab7ac05b74806c1a86d52f6ae1b4f41aa27ff03132916b12b132c1970b2",
    "48a25652cf26b8db20a6d507329d8f3bb8fb225b358b2e75972988976085fdaf9a02f1704345216d963f9b4b86b3984b",
    "7a7cdf2982eaf1161fc98160add76105992fb2b1e6c6aa785923d20f72b1fc58232c2f8c56fc838ed1fbb46d1e863b26",
    "7d5ea1bef2b73ab8dbda5fc7adda98ca959843df2e02954753b8ecb1eb356665e938cf3d3d98856d2fcac6cabcce6475",
    "d02c89a682e8837529d2af6ee282ae26ffdfd94e11259178272e7958773890b1d1538deacd33ad7ce3738f12a4369c8f",
    "c3ec3a068c66558d98f316df7df0e72e2545c4b2e15af337557b8f51264a34d6092a482383cd94f783d1175f69218228",
    "1cda427ea40b403f703619c730c4382506b5b2b5597f0c8eb97f09e40ffea329b1982f95ecd5e22318d28eb1070e3bac",
    "68e79a9e17ad02f9e437f2077a71dc32cf3c56fd3eb08e1877aaea8e09107359c030cd9c35fcf02b030d0c767180e576",
    "ad5f2b5904d3e8f99a968ace32f98641f1bfe85e5948e05e61d5c9a273ca03eeb3cc0cc658440ba20416c00e846c9271",
    "172c72a860aecb400be3a2184128c316eb04eac6e1506468d5bdd8755d98da10f93cd7eb2194c56bb4b3a33ec0566d6c",
    "f9a5c807294bcf81424f041cdb89a3994a322d529a44f360f823ce1284f71d91d0be3c598689dc189c2e0ab42d0bbdc3",
    "79c1e33520f64025ed218c6d336022a724a8cf113c38536819a45450e579b84bc4b1dd596c50bab8bec91f0ea8664108",
    "09484006dd6901dfe7b7d185eed6e0f4166e3be6d8b0e467a9ea86e8bf2c570fa1fcd4915381debfe853f18b9deeff4a",
    "0d40c5a5dd797c27501aea3f7b4f3c7203a42c20d3fd5e390114969a4e0ab6077719bce17b06135cb97943b08db34e15",
    "74c8651b5737eff284a3c7345f62d4c5771340cf70db1ba7d7fc8c33a6956ece1001108975494d51da33ab5c3d5fd7e6",
    "e1da92765f28673c5e457b2bd669e57b2955a1e1d134aa9aa7884b332c49812486401d07f1a1ecf1fe785374ad37bee1",
    "65f80263f612b93025a5f15c05a544c240ac3d0f912093a85756ad88aa62301ef0d0bec24a549a0ea075d050c3199016",
    "6a3b8cd73479d3b07c3422ad4cfcd7a7e3f47f9c67e6d8ddd737efa82b25caf231ac568a835e9b1654c9ea412937965c",
    "7bf43895d783c02cc76581d5407d30fd8266eedfa6de32932dd3e01af46cd9b0c4e349892d9baaca2353e086e2d5b5b0",
    "959be546ee29fd81fc41910da9726cc9cb88cb62d413a528ec6d88bc9c4e2f1500746c3027ac290c9e970189fbd16535",
    "06de4f7ee7865f25dad01c656bdfec14588b0925812e843c2b3b2b23541c4b96d89a78f4ed89898d9ed8a00c27f45835",
    "c5e351a1ec0d701cf9ce93f5c304e15f911ad7b4f7f811e75726925775d051ff585a909c46ba6af62f5dc579ff7de3db",
    "88fd21c2a1da3c9e45b92ec70c5d08ca14dcacda962690d2134f3adeabb6cd816a19d0e8e5cbf8b9df62e36722ee5ebf",
    "4d0882f9d41427a91f48c9db5f6f6046446807edbea33bb3ae35016c845f6e7b29b84e65c21f47dfd5cf65df3ae0f849",
    "535f4a0258c0ffd765763e048cc3b9b84c29aac60a5e1fb7d9fa6a28410d6232335c07cb8251fef22d0f68c6d00ad0d3",
    "8c7a31ecd78df040c2ce3a5a0c5261d421b12de49bd0a638788a0186d2a3742633d59e4288fd6c1b4b599c7747d63562",
    "17703450d6254568627ce90655300bdcc9e9fcba6d27e01a7d1fd368fd87f05f34cff0b34be06879fda6aac65f95eb40",
    "ab814c739af0c3baaa3f44a5cbfd1a343c14cc01f7bfc0fb7d8497019df03c118af427ff65d014520c761722cc1b7220",
    "a8499c2502256296b26e6f4ade77d92ddefc59201e2d548dd9f8f78865e66e707c6e3e4b0d5bdf70a2c787487e34a8aa",
    "cfd85a8e2cb8a60434024e1683918ab758ff6ae456adaab398e3b44375817bda3388a13a12bb44e7c487fce0d9b67176",
    "ab8aaa8684c05adbb533f8dba565d9d9829d2f60aefe2204b7030c19381b8435fd21844cfef1581994d7c5aec3b73c4f",
    "2bfe83402e7ecab4c1cd42be0e5e78f01fd933e317262993365653049cbf10461bf101b4fa24df0d3453cede1d8f38eb",
    "7e4d61c99bc941d4569ed1df9a5a962876bc10a92b71ded15ff43815a483896c4f5b92fc00b02291ad69d0e5ca76646a",
    "ab85e2f246d67d6dc2db1be3f216ef362fbe7551c53783272ca44b19a08682df013d8652f2b06101ab0cdd912c361392",
    "9fc306354ef5a9b29a9d9368b282a57bf8943126e46c0318860b02d465a371efb0ccf67c5f470f2240de5f1bd7da2f50",
    "eefe057e1f169ac0d426ab2f530d9f56cbf78f4c25ed41ffa72ac6a7ac949c4d5653dbae0ce935e81d2c9ad7c67eba13",
    "935c64975985b2b4df9ab27b121ba35765b3efccae3f876056fad9e7d5e6e22c2093d2c3edf991eb58b98c41a15bf392",
    "332506edc15adaa9e6c633eaa626d68ee22481159769ddf9fe0995153cf9b3177cd82f35af5f2bdee29005c06f2a8391",
    "905c4735ed5614ed4159dbabc02bcf1e775d8811df13a415f341da9e3a4cff2ae27a1e2e84e09a7610cd5cc355f17253",
    "48e67aa5bb1a2368f1cd0d96a82aaaa54f657663d9786aa14b04c111981689788d79bc58581e253e79cf1d6a937a4b54",
    "e7d7af0abe1846d5c135463d47730468534c9c518cf2dc700fe55b61c0379793dd20da9b24f4f510b4a21fbfabe30564",
    "d6872a0b86f92f3abf6042793544dd881239c4235ffc21fd17221d984ea9fc3fbb32ee61f9f17f33ac379c078cb7370b",
    "d76a70781a44296289b655498260b81563ddb113ebb1caf6adfba8aa3caf799f3eef9649be267db35a5d7c41ec5140dd",
    "db777a9f5532f5f97467d7da842288088779220761519203fb093be8b9a03b0c0c2c1205dd0a5af09134efea90795fc0",
    "89e45ca4c15c00eff815e49b1b43b3ef85ecd00377ff13882bf75c9466143b9be1e6f92b1727a73600d4d8deb4e52472",
    "842c78fcd401210ddcea290ecd6f8efc48d46f49a450cd5918e92667ce5c5220a7ca9bb5dc4131c3a1192498a6a5be82",
    "badc1faed4aaacfbb00ed775d307aae6610820b520ed0074b424162e723762a6d94703749e71c22ce1d7c8f0",
);
const OUT_LEN4096: &str = concat!(
    "0102030405060708090a0b0c96f47b14b0a64333ea71adab41afd361d8ec585d3dafab171f90c9928462c38b742e41c1",
    "bc41dd873e183ffbef7ae516a0ac739e2afb6278f3f469f249cab7b110b22b40493bc01e5825a9e8b4b8c00a038016b7",
    "5a7913a0d524ebde574b5f5db2f3595d96bedafb5be1e504dd1311ea06289a0e984a895d71694b8e31a42c2b1adc776b",
    "c6b5b0cf00f0af15e601105884c48038f2d3bb4c80fab4862a1b31f6b4cb971fa13a13f032d752ff23fb66509dc13e39",
    "64b242e64b5b816d5adb143326c29a484f216c2704379a4cb2ac8d64b012ee3a108fa90670978cb7a93aa39e4ae584ca",
    "3364dc3983a45769b0d0a26c636725955ee8ed554e201773f2cfb17cbfd9beaf9213bf5421ede5b9f0b06601ab895272",
    "37016f5df64455f00da54304cf23e82b74284fcb40def2dab99cf8a05207acdb3a15b98e2b012651cf6cade2f8a493c1",
    "85d20202c5ec55792a1a96ce333c50e04a0fd9c6bcba281715887496becb3269b135f1069fd74923a2da267f6136ad7c",
    "53b57512374a24df50ca4292ca1f772e9262cbb7ae7d8c8b63bbeece0d636753e6974c02323cb17f9d069eb03fb72201",
    "e7afc2a4d8790534a85ef9e42f647cefa876019bbadd3d11e548468f98ade92416fe1b39356bd35d3ea8b3e29b9de4de",
    "2f8849325881713625e59d055bf775148278afc501fc287cb5dd5d7e3dedc87413104b25bdcbacdc3f7147b3746e588a",
    "e39a5ceba1164e24795eaf2a797fa6034797be40be27983a297705279f5fd5291ad29915962ce5442b539b1502a0be79",
    "bf4ca5fc154110f94362b1fca0adf3deb5104547e354264278ed7441000b5ecda95baf1ef8fc6417eb7d6d55a188097b",
    "f69c0d2470ba0be3ed0f8dc7f22310f259a2322836c4aba28ad81af515ece249590b420c8275fd5c1c3cfda9b397c865",
    "76e4edeb41a584b601ddebccefbe1b290281efcc81c7f75b06ce255b8c41833cc6a54d43d6f35f1a04d91547623d0863",
    "fc4d16b41dfb7e90d59c2f55100ba22066f3bd2caeb764cf7c105385518cf3901dcbd6f4a9db61e2e98482a891a1c4c0",
    "fae4bae30eca9889840aa26128b10d62a5dc01c732ab8927fe560dd74f49ec3279121d67786736df120cbbe88ee83824",
    "912c85478cbb8627f2ec3560ec5d0c39396310fcfb4df0286f746a633c19402966b0bd1dcf606a8b377b975c0f0af445",
    "49cd3045af808e4f57a573818b17a4ae80b39585b9b88ed5dae85469dc916be74a9ecd5e0e5ce2f91bb32d8526289ec1",
    "2b754580051db09cd609e3bf745671c64c4cb7e63f60423bddcbafcc71af202a4f70abc6d717437cb97892b11c4408e8",
    "c43eebe26dfac28baed001eecf565ceb38175c3b6814b2b8a04b6722d6df4da3a77323112e9086e932e50f10ab9bfe01",
    "91ad6cb49c02e901a78ffabb5f40f692e28f2a15db449022e0930402a796d9b891c6a00b8ee2d5954d730816ceb87d2b",
    "75eb04d231a043a111ed8ec50040d9107a50ddb425225850762d7bff0ce0a5b57fa8bd8a3972fbdec07f952b6f7f8b8f",
    "69db52024fa851f5946c9016f063e13ed7c13794a23c3111054330e60987173b301a20e2e453c52676bf48a3c1bfeabe",
    "2f9f13278403ab01f66690a2ac1272a48001bf4c0e9b535e6fff9ef3c51725cbc85728bf59a5186d8723e8912eefa760",
    "66aa59914da49c9f40d6ebcb646e3b8326e1aaf1cca4e45aa2aefecda25f8cd95ade6d566b1e6d9fa45431c2dabe42db",
    "da4c2e9eead8a97d9502b9053e2f7f5f3ed4282ebe87c2eb16fa0458525528a3d5bdb297687a901da4ca26bab96a57ce",
    "b41d8f66da34de30036a39897e73b29deefff7da92a0d102ebe2951354d48b451518c9d48b0fc3c9c6e8d870d718c6d1",
    "c73506d799149a9c89f263a72898ca927fdbca4d4c7c458e5fdfd3d124e2a6ae2a579241430011796db6620427703d2a",
    "19bba0dc8c34668978c3dd4d7049588c5aec7d07a16159fa4360036ced7600ae5127b30c39e08cdcdfa177dc89c31aba",
    "52045e38635566675691c88ddc0468a3a75ba50fff29134301237d7aa7e062a8e62a8e0883e4289311d1874f120fb68a",
    "9508a3ff84d80fec0629a12ced3ff66da9944430e08329f28b4ae30599355023ce24b1b684c6088418dc6291ba581d69",
    "136f157c749acb5c645b33db0d71f59208777a99cfc0548379500c99d9f01f5ccd4bf7b3878b45ed833d09f9a34f98f0",
    "65880e3158ef4aedcd4e5b5f8cf7078d36ea11fe543b9738fbb398e8aa2523a205ceea8ba6db6e031809b7de1bbe1c2e",
    "d9d3fa22ff8275bcfa36b61adaa3b5978c2f008a4262a54fd3a6b2ea5c54966b8ba10b6a94ccdb2fd3bf0d745b4cdb70",
    "8783b7cf9af557c814e932188b8f77ac4c3876dbf8af1dc9508879e04c1a168c4c2ede980344b81cb4094cd132f30a4f",
    "116c43fda01ce7e5eecc71aa0501d8e6b6bbbc6583922424f11ab8c0e8c7a27197e8c1850bbb266768846c30889f1194",
    "2ef4414f926bb8b13ec828baea1c6b775be888a4c65bc4e1236821896da3ec3ff6ae0726ccf158bfd48415e28a74fca8",
    "171e172ab471207d0e5a89bcd667d912eb623ecc76392d1fd5b854fad18b7567e699803100fcbb454707ca2494235a3a",
    "df12a88c882a4e514eea01fce4034f61f7e2aab7ac05b74806c1a86d52f6ae1b4f41aa27ff03132916b12b132c1970b2",
    "48a25652cf26b8db20a6d507329d8f3bb8fb225b358b2e75972988976085fdaf9a02f1704345216d963f9b4b86b3984b",
    "7a7cdf2982eaf1161fc98160add76105992fb2b1e6c6aa785923d20f72b1fc58232c2f8c56fc838ed1fbb46d1e863b26",
    "7d5ea1bef2b73ab8dbda5fc7adda98ca959843df2e02954753b8ecb1eb356665e938cf3d3d98856d2fcac6cabcce6475",
    "d02c89a682e8837529d2af6ee282ae26ffdfd94e11259178272e7958773890b1d1538deacd33ad7ce3738f12a4369c8f",
    "c3ec3a068c66558d98f316df7df0e72e2545c4b2e15af337557b8f51264a34d6092a482383cd94f783d1175f69218228",
    "1cda427ea40b403f703619c730c4382506b5b2b5597f0c8eb97f09e40ffea329b1982f95ecd5e22318d28eb1070e3bac",
    "68e79a9e17ad02f9e437f2077a71dc32cf3c56fd3eb08e1877aaea8e09107359c030cd9c35fcf02b030d0c767180e576",
    "ad5f2b5904d3e8f99a968ace32f98641f1bfe85e5948e05e61d5c9a273ca03eeb3cc0cc658440ba20416c00e846c9271",
    "172c72a860aecb400be3a2184128c316eb04eac6e1506468d5bdd8755d98da10f93cd7eb2194c56bb4b3a33ec0566d6c",
    "f9a5c807294bcf81424f041cdb89a3994a322d529a44f360f823ce1284f71d91d0be3c598689dc189c2e0ab42d0bbdc3",
    "79c1e33520f64025ed218c6d336022a724a8cf113c38536819a45450e579b84bc4b1dd596c50bab8bec91f0ea8664108",
    "09484006dd6901dfe7b7d185eed6e0f4166e3be6d8b0e467a9ea86e8bf2c570fa1fcd4915381debfe853f18b9deeff4a",
    "0d40c5a5dd797c27501aea3f7b4f3c7203a42c20d3fd5e390114969a4e0ab6077719bce17b06135cb97943b08db34e15",
    "74c8651b5737eff284a3c7345f62d4c5771340cf70db1ba7d7fc8c33a6956ece1001108975494d51da33ab5c3d5fd7e6",
    "e1da92765f28673c5e457b2bd669e57b2955a1e1d134aa9aa7884b332c49812486401d07f1a1ecf1fe785374ad37bee1",
    "65f80263f612b93025a5f15c05a544c240ac3d0f912093a85756ad88aa62301ef0d0bec24a549a0ea075d050c3199016",
    "6a3b8cd73479d3b07c3422ad4cfcd7a7e3f47f9c67e6d8ddd737efa82b25caf231ac568a835e9b1654c9ea412937965c",
    "7bf43895d783c02cc76581d5407d30fd8266eedfa6de32932dd3e01af46cd9b0c4e349892d9baaca2353e086e2d5b5b0",
    "959be546ee29fd81fc41910da9726cc9cb88cb62d413a528ec6d88bc9c4e2f1500746c3027ac290c9e970189fbd16535",
    "06de4f7ee7865f25dad01c656bdfec14588b0925812e843c2b3b2b23541c4b96d89a78f4ed89898d9ed8a00c27f45835",
    "c5e351a1ec0d701cf9ce93f5c304e15f911ad7b4f7f811e75726925775d051ff585a909c46ba6af62f5dc579ff7de3db",
    "88fd21c2a1da3c9e45b92ec70c5d08ca14dcacda962690d2134f3adeabb6cd816a19d0e8e5cbf8b9df62e36722ee5ebf",
    "4d0882f9d41427a91f48c9db5f6f6046446807edbea33bb3ae35016c845f6e7b29b84e65c21f47dfd5cf65df3ae0f849",
    "535f4a0258c0ffd765763e048cc3b9b84c29aac60a5e1fb7d9fa6a28410d6232335c07cb8251fef22d0f68c6d00ad0d3",
    "8c7a31ecd78df040c2ce3a5a0c5261d421b12de49bd0a638788a0186d2a3742633d59e4288fd6c1b4b599c7747d63562",
    "17703450d6254568627ce90655300bdcc9e9fcba6d27e01a7d1fd368fd87f05f34cff0b34be06879fda6aac65f95eb40",
    "ab814c739af0c3baaa3f44a5cbfd1a343c14cc01f7bfc0fb7d8497019df03c118af427ff65d014520c761722cc1b7220",
    "a8499c2502256296b26e6f4ade77d92ddefc59201e2d548dd9f8f78865e66e707c6e3e4b0d5bdf70a2c787487e34a8aa",
    "cfd85a8e2cb8a60434024e1683918ab758ff6ae456adaab398e3b44375817bda3388a13a12bb44e7c487fce0d9b67176",
    "ab8aaa8684c05adbb533f8dba565d9d9829d2f60aefe2204b7030c19381b8435fd21844cfef1581994d7c5aec3b73c4f",
    "2bfe83402e7ecab4c1cd42be0e5e78f01fd933e317262993365653049cbf10461bf101b4fa24df0d3453cede1d8f38eb",
    "7e4d61c99bc941d4569ed1df9a5a962876bc10a92b71ded15ff43815a483896c4f5b92fc00b02291ad69d0e5ca76646a",
    "ab85e2f246d67d6dc2db1be3f216ef362fbe7551c53783272ca44b19a08682df013d8652f2b06101ab0cdd912c361392",
    "9fc306354ef5a9b29a9d9368b282a57bf8943126e46c0318860b02d465a371efb0ccf67c5f470f2240de5f1bd7da2f50",
    "eefe057e1f169ac0d426ab2f530d9f56cbf78f4c25ed41ffa72ac6a7ac949c4d5653dbae0ce935e81d2c9ad7c67eba13",
    "935c64975985b2b4df9ab27b121ba35765b3efccae3f876056fad9e7d5e6e22c2093d2c3edf991eb58b98c41a15bf392",
    "332506edc15adaa9e6c633eaa626d68ee22481159769ddf9fe0995153cf9b3177cd82f35af5f2bdee29005c06f2a8391",
    "905c4735ed5614ed4159dbabc02bcf1e775d8811df13a415f341da9e3a4cff2ae27a1e2e84e09a7610cd5cc355f17253",
    "48e67aa5bb1a2368f1cd0d96a82aaaa54f657663d9786aa14b04c111981689788d79bc58581e253e79cf1d6a937a4b54",
    "e7d7af0abe1846d5c135463d47730468534c9c518cf2dc700fe55b61c0379793dd20da9b24f4f510b4a21fbfabe30564",
    "d6872a0b86f92f3abf6042793544dd881239c4235ffc21fd17221d984ea9fc3fbb32ee61f9f17f33ac379c078cb7370b",
    "d76a70781a44296289b655498260b81563ddb113ebb1caf6adfba8aa3caf799f3eef9649be267db35a5d7c41ec5140dd",
    "db777a9f5532f5f97467d7da842288088779220761519203fb093be8b9a03b0c0c2c1205dd0a5af09134efea90795fc0",
    "89e45ca4c15c00eff815e49b1b43b3ef85ecd00377ff13882bf75c9466143b9be1e6f92b1727a73600d4d8deb4e52472",
    "842c78fcd401210ddcea290ecd6f8efc48d46f49a450cd5918e92667ce5c5220a7ca9bb5dc4131c3a1192498a6a5be82",
    "badc1faed4aaacfbb00ed775d307aae6610820b520ed0074b424162ebcb7526c7eb86e5fd3b9f9c4b09fb89e",
);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-store-t214-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn kek() -> Key32 {
    Key32::from_array([0x42; 32])
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").unwrap();
        s
    })
}

fn text_4096() -> Vec<u8> {
    (0..4096).map(|i| 0x20 + (i % 95) as u8).collect()
}

/// A fixed nonce 0x01..0x0c that counts how many times it was asked for.
fn counting_nonces(count: &Arc<AtomicUsize>) -> Box<dyn NonceSource> {
    let c = Arc::clone(count);
    Box::new(move || {
        c.fetch_add(1, Ordering::SeqCst);
        NONCE
    })
}

struct Fixture {
    _dir: TempDir,
    path: PathBuf,
    store: WriteStore,
    nonce_count: Arc<AtomicUsize>,
}

fn fixture(tag: &str) -> Fixture {
    let dir = TempDir::new(tag);
    let path = dir.0.join("keys.sqlite");
    __create_keystore_with_kek(&path, &kek(), &SALT).unwrap();
    let nonce_count = Arc::new(AtomicUsize::new(0));
    let store = __open_for_write_with_kek(&path, kek(), counting_nonces(&nonce_count)).unwrap();
    Fixture {
        _dir: dir,
        path,
        store,
        nonce_count,
    }
}

fn status_of(d: MessageDirection) -> MessageStatus {
    match d {
        MessageDirection::In => MessageStatus::Received,
        MessageDirection::Out => MessageStatus::Sent,
    }
}

fn put(
    f: &mut Fixture,
    ik: &[u8; 32],
    msg: &[u8; 16],
    d: MessageDirection,
    text: &[u8],
) -> Result<(), StoreError> {
    with_write_transaction(&mut f.store, |tx| {
        tx.messages_put(ik, msg, d, status_of(d), 1000, text)
    })
}

fn rows(f: &Fixture) -> Vec<Vec<u8>> {
    let c = Connection::open_with_flags(&f.path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut st = c.prepare("SELECT body FROM messages").unwrap();
    st.query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn body_of(f: &Fixture) -> Vec<u8> {
    let mut r = rows(f);
    assert_eq!(r.len(), 1);
    r.pop().unwrap()
}

fn aad(ik: &[u8; 32], msg: &[u8; 16], dir: &str) -> Vec<u8> {
    let mut a = ik.to_vec();
    a.extend_from_slice(msg);
    a.extend_from_slice(dir.as_bytes());
    a
}

fn open_body(
    body: &[u8],
    ik: &[u8; 32],
    msg: &[u8; 16],
    dir: &str,
) -> Result<Vec<u8>, CryptoError> {
    let key = messages_key(&kek());
    let nonce: [u8; 12] = body[..12].try_into().unwrap();
    aead::open(&key, &nonce, &aad(ik, msg, dir), &body[12..]).map(|z| z.to_vec())
}

fn one_body(d: MessageDirection, text: &[u8]) -> Vec<u8> {
    let mut f = fixture("one");
    put(&mut f, &IK, &MSG, d, text).unwrap();
    body_of(&f)
}

fn expect_invalid(r: Result<(), StoreError>, text: &str) {
    match r {
        Err(StoreError::InvalidInput(t)) => assert_eq!(t, text),
        other => panic!("expected InvalidInput({text:?}), got {other:?}"),
    }
}

#[test]
fn python_vectors_are_self_consistent() {
    assert_eq!(hex(&aad(&IK, &MSG, "IN")), AAD_IN);
    assert_eq!(hex(&aad(&IK, &MSG, "OUT")), AAD_OUT);
    assert_eq!(hex(messages_key(&kek()).expose_secret()), K_BODY);
}

#[test]
fn body_len1_in_matches_python() {
    let b = one_body(MessageDirection::In, b"A");
    assert_eq!(b.len(), 29);
    assert_eq!(&b[..12], &NONCE);
    assert_eq!(hex(&b), IN_LEN1);
}

#[test]
fn body_len1_out_matches_python() {
    let b = one_body(MessageDirection::Out, b"A");
    assert_eq!(b.len(), 29);
    assert_eq!(&b[..12], &NONCE);
    assert_eq!(hex(&b), OUT_LEN1);
}

#[test]
fn body_len4096_in_matches_python() {
    let b = one_body(MessageDirection::In, &text_4096());
    assert_eq!(b.len(), 4124);
    assert_eq!(&b[..12], &NONCE);
    assert_eq!(hex(&b), IN_LEN4096);
}

#[test]
fn body_len4096_out_matches_python() {
    let b = one_body(MessageDirection::Out, &text_4096());
    assert_eq!(b.len(), 4124);
    assert_eq!(&b[..12], &NONCE);
    assert_eq!(hex(&b), OUT_LEN4096);
}

#[test]
fn direction_changes_tag_only() {
    for text in [b"A".to_vec(), text_4096()] {
        let i = one_body(MessageDirection::In, &text);
        let o = one_body(MessageDirection::Out, &text);
        let n = i.len();
        assert_eq!(n, o.len());
        // same key, nonce and text: the ciphertext is the same, only the tag (AAD) differs
        assert_eq!(i[..n - 16], o[..n - 16]);
        assert_ne!(i[n - 16..], o[n - 16..]);
    }
}

#[test]
fn decrypts_with_correct_aad() {
    for (d, name) in [(MessageDirection::In, "IN"), (MessageDirection::Out, "OUT")] {
        for text in [b"A".to_vec(), text_4096()] {
            let b = one_body(d, &text);
            assert_eq!(open_body(&b, &IK, &MSG, name).unwrap(), text);
        }
    }
}

#[test]
fn wrong_aad_is_refused() {
    for (d, own, other) in [
        (MessageDirection::In, "IN", "OUT"),
        (MessageDirection::Out, "OUT", "IN"),
    ] {
        let b = one_body(d, b"hello");
        assert_eq!(open_body(&b, &IK, &MSG, own).unwrap(), b"hello");
        assert!(matches!(
            open_body(&b, &IK, &MSG, other),
            Err(CryptoError::AeadOpen)
        ));
        assert!(matches!(
            open_body(&b, &IK, &[0x02; 16], own),
            Err(CryptoError::AeadOpen)
        ));
        assert!(matches!(
            open_body(&b, &[0x32; 32], &MSG, own),
            Err(CryptoError::AeadOpen)
        ));
    }
}

#[test]
fn flipped_bit_is_refused() {
    let b = one_body(MessageDirection::In, b"hello world");
    for pos in [12, b.len() / 2, b.len() - 1] {
        let mut bad = b.clone();
        bad[pos] ^= 0x01;
        assert!(matches!(
            open_body(&bad, &IK, &MSG, "IN"),
            Err(CryptoError::AeadOpen)
        ));
    }
    // a changed nonce is refused as well
    let mut bad = b.clone();
    bad[0] ^= 0x01;
    assert!(matches!(
        open_body(&bad, &IK, &MSG, "IN"),
        Err(CryptoError::AeadOpen)
    ));
}

#[test]
fn refused_texts_leave_no_row() {
    let too_long_ascii = vec![b'A'; 4097];
    let too_long_utf8 = "\u{44f}".repeat(2049).into_bytes();
    assert_eq!(too_long_utf8.len(), 4098);
    let cases: [(&[u8], &str); 8] = [
        (b"", ERR_RANGE),
        (&too_long_ascii, ERR_RANGE),
        (&too_long_utf8, ERR_RANGE),
        (b"\xff", ERR_UTF8),
        (b"\x80", ERR_UTF8),
        (b"\xc3", ERR_UTF8),
        (b"A\xc3", ERR_UTF8),
        (b"\xed\xa0\x80", ERR_UTF8), // a UTF-16 surrogate encoded in UTF-8
    ];
    for d in [MessageDirection::In, MessageDirection::Out] {
        let mut f = fixture("refused");
        for (text, msg) in cases {
            expect_invalid(put(&mut f, &IK, &MSG, d, text), msg);
            assert!(rows(&f).is_empty());
        }
    }
}

#[test]
fn boundary_texts_pass() {
    let multi = "\u{44f}".repeat(2048).into_bytes();
    assert_eq!(multi.len(), 4096);
    for text in [b"A".to_vec(), multi, text_4096()] {
        let mut f = fixture("boundary");
        put(&mut f, &IK, &MSG, MessageDirection::In, &text).unwrap();
        let b = body_of(&f);
        assert_eq!(b.len(), 12 + text.len() + 16);
        assert_eq!(open_body(&b, &IK, &MSG, "IN").unwrap(), text);
    }
}

#[test]
fn nonce_use_on_refusals() {
    // Refusals before the text (status pair, ts_ms) do not take a nonce.
    let mut f = fixture("nonce");
    let base = f.nonce_count.load(Ordering::SeqCst);
    let r = with_write_transaction(&mut f.store, |tx| {
        tx.messages_put(
            &IK,
            &MSG,
            MessageDirection::In,
            MessageStatus::Sent,
            1,
            b"A",
        )
    });
    expect_invalid(
        r,
        "status: IN \u{2014} RECEIVED; OUT \u{2014} SENT or DELIVERED",
    );
    let r = with_write_transaction(&mut f.store, |tx| {
        tx.messages_put(
            &IK,
            &MSG,
            MessageDirection::In,
            MessageStatus::Received,
            -1,
            b"A",
        )
    });
    expect_invalid(r, "ts_ms: an integer 0..2^63-1");
    assert_eq!(f.nonce_count.load(Ordering::SeqCst), base);
    // The text is checked AFTER the nonce is drawn (`messages_body_encrypt`: the AAD, the nonce,
    // then `_message_plain`): each refused text consumes exactly one nonce; a success also one.
    expect_invalid(put(&mut f, &IK, &MSG, MessageDirection::In, b""), ERR_RANGE);
    assert_eq!(f.nonce_count.load(Ordering::SeqCst), base + 1);
    expect_invalid(
        put(&mut f, &IK, &MSG, MessageDirection::In, b"\xff"),
        ERR_UTF8,
    );
    assert_eq!(f.nonce_count.load(Ordering::SeqCst), base + 2);
    put(&mut f, &IK, &MSG, MessageDirection::In, b"A").unwrap();
    assert_eq!(f.nonce_count.load(Ordering::SeqCst), base + 3);
}
