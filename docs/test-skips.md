# Test skips

The test sets in `crypto\v2`, `tools` and `channel` contain no skipped tests. Platform checks that run only on Windows are not skips on the publication target, and no test is skipped for debt.

## Manual checks

Scripts that need real accounts, a real Tor binary or an installed scheduled task are kept out of the automatic test sets. Their names start with `manual_`, so the `test*.py` discovery does not pick them up.

| Script | What it checks | Requirements |
|---|---|---|
| `tools\manual_check_bridges_fingerprint.py` | the bridge configuration fingerprint equals the reference on this machine | `MYRTANA_BRIDGES` set in the environment; exit code 0, 1 or 2 |
| `channel\manual_check_chan_account.py` | the `\Myrtana\MyrtanaChannel` task: account, logon type, run arguments | the channel account created manually by the owner; `setup_chan_account.ps1` is not part of the publication |
| `channel\manual_check_two_accounts.py` | the window pipe between two real accounts | two accounts (`chan`, `window`) and a third (`foreign`); see the script docstring |
| crypto\v2\manual_check_8dot3.py | the 8.3 short-name path for a non-ASCII profile folder (Windows) | 8.3 names enabled on the volume; exit 2 means they are disabled (nothing to check) |

## Removed from the sets

- `crypto\v2\test_t124_core.py`: duplicate `DeliveryCommandTests`; the class in `test_core_own_card_delivery.py` is the one kept.
- `tools\test_logo_icon_set.py`: `test_5_old_files_moved` (the `assets\old` folder is not part of the publication).
- `tools\test_third_party_licences.py`: duplicate licence test; the source-file check is in `tools\test_t161_licenses.py`.
- `tools\test_measure_restart.py`: the reference-fingerprint test, now `tools\manual_check_bridges_fingerprint.py`.
- `channel\test_manager.py` and `channel\test_windows_pipe.py`: the classes that need real accounts, now the manual scripts above.

The distribution-copy comparison is performed by `build\installer\build_installer.ps1`, which compares the source `THIRD_PARTY_LICENSES.txt` with the copy in `dist\Myrtana` and stops on a mismatch.