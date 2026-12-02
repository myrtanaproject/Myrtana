# Moving a Myrtana node to another location

Date: 2026-11-27

For: the node owner.

The move is done by copying the storage file while the core is closed.

## Steps

1. Stop the core: close the core window or press Ctrl+C in its console.
2. Copy `keys.sqlite` to a new folder (for example, `D:\Myrtana\keys.sqlite`). Do not copy auxiliary files. If `keys.sqlite-journal` is next to it, do not copy it: first stop the core (step 1) and wait until this file disappears.
3. The owner starts the core with the environment variable `MYRTANA_STORE_PATH` set to the new path of `keys.sqlite`. Then the launcher `tools\run_node_ui.py` connects to the already running core by its channel name; `--store` is given the same new path. Example:
   `tools\run_node_ui.py --pipe <channel name> --store <new path to keys.sqlite>`
   The channel name and the path are filled in by the owner. Do not write passwords on the command line.
   The `--store` parameter sets only the expected path for display and checks in the window. Which file the core opens is determined by `MYRTANA_STORE_PATH` when the core is started.
4. Open the node with the password in the "Open node" window. The window shows the line "Storage: <path>" (read only); make sure the path in it is the new one.
5. Check the contacts (command `contacts_list`) and the correspondence (`messages_list`): the contacts are in place, the messages are visible.
6. Delete the old file only manually and deliberately. Do not delete it automatically.

## What is not moved

- Only the storage file is moved.
- The mnemonic and the password are not copied and are not stored in the file in plain form.
- The node is opened with the password. If the password is lost, recovery goes by the mnemonic (see the restore screen).

## If something goes wrong

- The core does not start: check that the path in `--store` or `MYRTANA_STORE_PATH` points to an existing `keys.sqlite` and that the old core has been stopped. Start it again.
- The path does not match: the window cannot check which file the running core works with. The path in `--store` sets only the expected path for display and checks in the window; the file the core opens is set by the `MYRTANA_STORE_PATH` variable when the core is started. Therefore start the core with the same path as in `--store`, and after opening check the "Storage: …" line in the window and the contacts.
- The path in the window is not the expected one: the core opened another file. Stop the core, check `MYRTANA_STORE_PATH`, and start the core again.
- The contacts are not visible: make sure the copied file is the one that is open (the path is shown in the read-only "Open node" window), and repeat `contacts_list`. Do not delete the old file until everything is checked.
- `keys.sqlite-journal` remains: the core was not stopped completely. Stop the core (step 1), wait for the file to disappear, and only then copy `keys.sqlite`.
