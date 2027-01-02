# Backup

> hopmail notices damage. Only a backup repairs it.

> [!CAUTION]
> There is one copy of every message. Without a backup, a damaged file is a lost message.

```mermaid
flowchart LR
  v[(Volume)] -->|1 · snapshot, or in the order of BAK.2| b[(Backup<br>ciphertext)]
  r[Root key] -->|2 · somewhere else| k[(Secret store)]
  o[Recovery key] -->|3 · offline| s([Safe])
```

## Invariants

| | | Because |
| --- | --- | --- |
| **BAK.1** | Any file tool works, on the running server. Everything is already encrypted. What was acknowledged before the copy began is in it; a commit that was copied halfway [is cut off](journal.md#torn-or-damaged) by the restore | Nothing to export, nothing to decrypt |
| **BAK.2** | Copy the server's own journal, then the accounts' journals, then objects, then `keyring`, `recovery`, `SPEC/` and `FORMAT`, within 7 days; or take one filesystem snapshot | What's copied later must cover what was copied earlier: accounts as far as the server's journal knows them, objects the journals name, keys that open all of it. JRN.9 keeps deleted objects around long enough |
| **BAK.3** | The root key is backed up elsewhere, never beside the data | KEY.1 |
| **BAK.4** | Each closed file can be checked without any key, by its trailer. A journal segment without one is open, or was cut by a crash | The backup host needn't be trusted |
| **BAK.5** | A scrub reads every file at least monthly and alerts on the first bad one | While a good copy still exists |
| **BAK.6** | One damaged file can be put back alone; it must match the commitment the journal names | Repair can't become substitution |
| **BAK.7** | A whole restore is a command, not a copy: it sets a new incarnation, and gives every mailbox a new `UIDVALIDITY` of its own, counted up in each account from the greater of the last one plus 1 and the time in seconds | Old tokens would otherwise hide changes. The lost time may have given any number up to now |

## Reading it without hopmail

The volume says what it is:

```
FORMAT              plain text: `#` comments, then a name, a space and a version a line:
                    hopmail-volume 1, container 1, schema 1. All three, and no other.
                    While it's being restored, also: restoring 1
SPEC/               the storage pages as shipped, and every standard they cite
recovery{,.2}       root key, sealed to the recovery key
keyring{,.2}        account keys, sealed to the root key
lock
accounts/<account id>/        the server's own is all zeros
  objects/<xx>/<object id>    xx: the id's first byte
  journal/<segment>.seg       numbered from 1, in decimal without leading zeros
  journal/<commit>.ckp        numbered by its commit, the same way
  journal.2/                  the second copy
index/              delete freely
```

A server that finds another line in `FORMAT`, or misses one, doesn't open the volume (UPG.5). Nothing vouches for the file itself. Every other file says its own version, so a reader can go on, and says what's wrong.

With the recovery key, those pages, and any AES, HKDF, CBOR and zstd library, every message, event and contact can be extracted. A standalone reader, sharing no code with the server, does exactly that in every release's tests.

## Taking one

As root or the server's user, with the server running, into a directory that isn't there yet. [In a cluster](../operate/restore.md#taking-a-backup) it takes a pod:

```sh
volume=/var/lib/hopmail
to=/backup/hopmail-$(date +%F) server=accounts/00000000000000000000000000000000
mkdir -p "$to" && cd "$volume"
cp -a --parents "$server" "$to"
for a in accounts/*; do [ "$a" = "$server" ] || cp -a --parents "$a/journal" "$a/journal.2" "$to"; done
for a in accounts/*/objects; do [ ! -d "$a" ] || cp -a --parents "$a" "$to"; done
cp -a keyring keyring.2 recovery recovery.2 FORMAT "$to"
```

`cp` may miss a file called `.tmp-…`, which was never part of the volume.

## Restoring

**One file:** put it back under its name. A closed file older than its damage is in some older backup.

**Everything**, on this machine or another. In containers, [with these commands](../operate/restore.md):

1. Stop the server, one that waits for a volume too: it would serve the copy as it is. Move the old volume out of the way: it may still have what the backup hasn't.
2. Copy what's in the backup to the empty place, and make it the server's user's: `mkdir -p /var/lib/hopmail && cp -a /backup/hopmail-2027-01-02/. /var/lib/hopmail`
3. Put the root key at `server.root_key`. Or have the recovery key at hand, and let the server's user write to that directory for now. Set the clock.
4. `hopmail-server restore`, as the server's user. A recovery key that's typed doesn't show.
5. Start the server.

| The command | |
| --- | --- |
| **First** | Checks every key file, journal and object, and lists by file what's wrong. What has a good second copy is mended later. Files in a journal that a checkpoint replaced aren't checked: nothing needs them. Nothing is changed until you type `yes` |
| **Stops at** | A damaged journal; an account's journal that isn't the one the server's own knows; a clock behind the newest commit. Copy those files again, or take another backup |
| **Stops, unless told `--accept-damage`** | A damaged or missing object, or `recovery` in both copies. Those stay lost, and the rest is restored |
| **Says** | Each account, its messages, its last commit and when that was; what was cut off, and whether an account is older than the rest |
| **If it's interrupted** | Run it again: it starts over. No server opens the volume until then, and `init` makes none of it |

What arrived or changed after the backup is lost; a relay or MTA that still holds mail delivers it again. **What was revoked or suspended since is valid again, app passwords too: do it again.** Every client loads its mail anew.

> [!WARNING]
> A copy that's started without `restore` can't be told from the original. Clients that saw a later state then miss changes, silently.

## Rehearse

| Every | Do |
| --- | --- |
| Release | [Restore](#restoring) a backup elsewhere and let hopmail verify it |
| Year | Recover the root key from the recovery key |

---
<small>Related: [Keys](keys.md) · [Journal](journal.md) · [In containers](../operate/restore.md) · [Observing](../operate/observe.md)</small>
