# Keys

> One key off the volume opens it. One key off the premises recovers it.

![The recovery key opens the root key; the root key opens the keyring; the keyring holds each account's keys, from which every file's key is derived.](../diagrams/keys.svg)

| Key | Lives | Opens | Replaced by |
| --- | --- | --- | --- |
| **Recovery** | Offline, on paper or a token | The root key | Making a new one with the root key at hand |
| **Root** | A secret mount, never the volume | The keyring | A ceremony with the recovery key; rewrites two small files |
| **Account**, one per epoch | The keyring | That account's files | A new epoch; old files stay readable |
| **System** | The keyring | Server-wide state: accounts, groups, credentials | As an account's |
| **File** | Nowhere | One file | Never reused |

All are 256 random bits and symmetric.

## Invariants

| | | Because |
| --- | --- | --- |
| **KEY.1** | The root key is never on the volume, or in its backup | A copy of the disk is useless alone |
| **KEY.2** | Account keys are random, not derived from the root | Dropping one from the keyring erases that account |
| **KEY.3** | No public-key encryption in the store | Nothing there for a quantum computer to break |
| **KEY.4** | The keyring and the sealed root key exist twice, each sealed on its own, with a generation number. The highest that verifies wins, and replaces the other before anything else is written | Small, and losing them loses everything |
| **KEY.8** | A new key seals nothing until both keyrings that hold it are durable | Otherwise a crash leaves mail nobody can open |
| **KEY.9** | An account's key epoch never goes down along its journal | A stolen old key can't write new history |
| **KEY.5** | Nothing is served until the recovery key has been typed back. A server without a volume waits for that, and holds nothing meanwhile. One with accounts but no `FORMAT` was made once: it isn't waited for, and never made again | An untested recovery key is a hope |
| **KEY.6** | Keys are erased from memory when dropped, never swapped, logged or dumped. So the keyring and the sealed root key are [stored as they are](container.md#inside) | The compressor keeps copies it doesn't erase |
| **KEY.7** | A file's purpose is part of its key derivation | One kind can't be passed off as another |

## Two copies

The keyring and the sealed root key are both kept this way. The first copy is durable before the second is begun.

| On opening, a copy | |
| --- | --- |
| Is missing, doesn't verify, or has the lower generation | It's rewritten from the other, with the other's generation. One that didn't verify alerts |
| Can't be read because the drive reports an I/O error | It's rewritten too, as damage. The other may be older, but what only the newer held has sealed nothing yet (KEY.8) |
| Can't be opened for any other reason: permissions, a key that isn't there, a version, suite, type or field this build doesn't know | Nothing is written, and the server doesn't start: the copy may be sound, and the newer one |
| Has the other's generation and different contents | The same: that can't come from a crash |

If writing either copy fails, nothing more is written until both have been opened again.

Damage to the few plain bytes that name the version, suite, purpose or key looks like a version or key that isn't known. In version 1, a trailer that doesn't match shows that it's damage; of another version that can't be said. Someone who knows it's damage moves that copy away, and the next start restores it.

## What erasing means

| Erase | Done by | Holds once |
| --- | --- | --- |
| An account | Rewriting both keyrings without its keys | Every backup of an older keyring is gone, or the root and recovery keys that open those are; and the drive reuses the blocks |
| One message | Deleting its file | Backups expire, and the drive reuses the blocks |

## Replacing the root key

Needs the recovery key. Each step is durable before the next, and stopping anywhere leaves a volume that opens.

1. Seal `recovery` with both the old and the new root key in it, twice.
2. Put the new root key in the secret mount beside the old one.
3. Seal both keyrings to the new root key.
4. Seal `recovery` with only the new one, then remove the old from the mount.

## Losing them

| Lost | Then |
| --- | --- |
| Root key | The recovery key yields it |
| Recovery key | Make a new one now, with the root key |
| Both | Everything is gone. There is no other way in |
| Root key **stolen**, with a copy of the volume | Assume all of it is read. New root key, new epochs. Everything sealed before stays readable to the thief, here and in backups, until [resealed](journal.md#resealing) |

---
<small>Standards: [HKDF](../../references/crypto/rfc5869.txt) · Related: [Schema](schema.md) · [Container](container.md) · [Backup](backup.md) · [Cryptography](../security/cryptography.md)</small>
