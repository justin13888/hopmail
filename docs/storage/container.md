# Container

> The one file format for everything at rest. Readable from this page, the [schema](schema.md) and published standards.

![A plaintext header, optional recipients, 64 KiB sealed segments, and a SHA-256 trailer.](../diagrams/container.svg)

![open](../badges/open.svg) Version 1 is frozen only after the [benchmark](benchmark.md), a second independent reader, and an outside cryptographic review.

## Layout, version 1

Integers are big-endian.

| Offset | Bytes | |
| ---: | ---: | --- |
| 0 | 8 | Magic `89 48 4F 50 0D 0A 1A 0A`; a transfer that rewrites line endings breaks it visibly |
| 8 | 2 | Container version, `1` |
| 10 | 2 | Suite: `1`, or `2` with recipients |
| 12 | 1 | log₂ of the segment size, `16`; `0` in a [journal](journal.md), whose frames vary |
| 13 | 1 | Purpose: `1` object, `2` journal, `3` keyring, `4` recovery, `5` index, `6` relayed message, `7` checkpoint |
| 14 | 2 | Number of recipients: `0` in suite 1, at least `1` in suite 2 |
| 16 | 16 | [Key id](schema.md#keys); zeros in suite 2 |
| 32 | 32 | Salt, random for every file |
| 64 | 32 | Key commitment |
| 96 | *n* × 1729 | [Recipients](#recipients) |
| … | | Segments: 65 536 bytes and a 16-byte tag, except the last, which holds 1 to 65 536 |
| end − 32 | 32 | SHA-256 of every byte before it |

## Sealing

```
prk             = HKDF-Extract(SHA-256, salt, key)
okm             = HKDF-Expand(prk, "hopmail container 1" ‖ header[0..64] ‖ SHA-256(recipients), 64)
seal_key        = okm[0..32]          commitment = okm[32..64]
nonce(i, final) = 7 zero bytes ‖ u32 i ‖ u8 final
segment i       = AES-256-GCM(seal_key, nonce(i, final), plaintext, no associated data)
final           = 1 for the last segment, else 0
```

In suite 1 `recipients` is empty: the SHA-256 of nothing goes in.

A reader checks, in order: magic, version, known values, key id and commitment, each tag, that the last segment and only it is final, then the metadata against the file's name, place and purpose. Having read everything it also checks the padding, the trailer and the body's hash.

To read only part of a body, it opens the segments the metadata is in, the last one, which settles the file's length, and those the part needs. A compressed body is read from its start.

## Inside

`u32 metadata length ‖ metadata ‖ body ‖ zero padding`. Metadata is deterministic CBOR, [defined here](schema.md); unknown keys are kept and ignored. The body's length is in the metadata. Padding that isn't zero, or is more or less than the rule below gives, is an error.

With *L* the bytes before the padding, they are padded to 3952 if *L* is at most 3952, otherwise to Padmé(*L*). That makes the smallest file 4096 bytes. Padmé rounds *L* up to a multiple of 2^(*E* − *S*), where *E* = ⌊log₂ *L*⌋ and *S* = ⌊log₂ *E*⌋ + 1.

The body is one zstd frame, or stored as it is where that isn't smaller or is smaller than 1⁄1024, and always in a keyring or recovery file ([KEY.6](keys.md#invariants)). A reader needs to allow no more than:

| Metadata | Body | A body over its stored size | zstd window |
| ---: | ---: | ---: | ---: |
| 1 MiB | 1 GiB | 1024 times | [8 MiB](../../references/crypto/rfc9659.txt) |

Mail bodies are the exact [RFC 5322](../../references/message/rfc5322.txt) bytes; calendars, [iCalendar](../calendar/model.md); contacts, [vCard](../contacts/model.md).

## Recipients

Suite 2, only for relayed mail: its writer must not be able to read it. Suite 1, but with `key` 32 random bytes, sealed to each recipient as `recipient id (16) ‖ encapsulation (1665) ‖ sealed key (48)`.

HPKE base mode, MLKEM1024-P384 · HKDF-SHA384 · AES-256-GCM, `info = header[0..64]`, empty `aad`. The recipient id is the first 16 bytes of the SHA-256 of its public key.

> [!NOTE]
> Suite 2 follows a draft, so it isn't part of what version 1 freezes. It may be replaced once no relayed mail is held in it.

## Invariants

| | | Because |
| --- | --- | --- |
| **STO.1** | A file is written once: temporary name, starting `.tmp-`, fsync, rename, fsync the directory and the parent of any directory just made, or found by a process that uses it for the first time. Never modified; only an open journal segment grows | Nothing to tear. What a crash leaves has a temporary name |
| **STO.2** | Every file has its own key, from 256 fresh random bits of salt | Counter nonces can't repeat |
| **STO.3** | No byte is released before its segment's tag verifies, and none counts as whole before the final one | Truncation is an error, not a short message |
| **STO.4** | Names are random. Nothing outside the seal says whose, what or when | A listing tells little |
| **STO.5** | Padded to at least 4 KiB, then by Padmé: at most 12% | Exact sizes identify messages |
| **STO.6** | Compressed alone, if at all: one zstd frame per file, no dictionary | A shared context leaks one message through another's size, and a lost dictionary loses them all |
| **STO.7** | Never deduplicated | Equality is information |
| **STO.8** | Filesystem times are never read, and never shown | Copies change them |
| **STO.9** | The body's own hash is checked after decompression | Catches our bugs, not just the disk's |

<details><summary>What it still shows</summary>

How many objects an account has and their padded sizes; which files share an account, a key and a purpose; how often an account changes, and roughly how much. To someone watching the disk, when. An encrypted filesystem below hides these from a stolen disk.
</details>

---
<small>Standards: [AES](../../references/crypto/fips-197.pdf) · [GCM](../../references/crypto/sp800-38d.pdf) · [AEAD](../../references/crypto/rfc5116.txt) · [HKDF](../../references/crypto/rfc5869.txt) · [SHA-2](../../references/crypto/rfc6234.txt) · [HPKE](../../references/crypto/draft-ietf-hpke-hpke-06.txt) · [HPKE, post-quantum](../../references/crypto/draft-ietf-hpke-pq-05.txt) · [CBOR](../../references/crypto/rfc8949.txt) · [CDDL](../../references/crypto/rfc8610.txt) · [zstd](../../references/crypto/rfc8878.txt), [window limits](../../references/crypto/rfc9659.txt)</small>
