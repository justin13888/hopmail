# Journal

> Messages never change. Everything about them does, and that lives here.

![Checkpoints and segments chained by hash; the index replays them; they name objects by id and commitment.](../diagrams/journal.svg)

Each account has one; so does the server, for state that belongs to nobody. Commits go into **segments**; now and then the whole state goes into a **checkpoint**: the store looks once an hour, and writes one if there were 1,000 commits or more since the last.

## Invariants

| | | Because |
| --- | --- | --- |
| **JRN.1** | A commit takes effect when all its frames are fsynced in both copies, the first before the second is written, and is acknowledged only then | Whole or absent |
| **JRN.2** | Commits are numbered from 1 with no gaps, below 2⁶³ | One counter serves IMAP, JMAP and DAV |
| **JRN.3** | Any failed write or fsync ends the segment, as a crash does. A new one starts, with a new salt. A frame number is never sealed twice | It would reuse a nonce |
| **JRN.4** | Every segment and checkpoint carries the chain hash up to it | Missing, reordered or swapped parts show |
| **JRN.5** | The two copies are byte for byte the same. On start, the longest valid chain found across both is the truth, and the lesser copy is rewritten from it before anything is served. Of the last segment both are, unless it's closed | They may differ after a crash or damage, or seem not to: what wasn't fsynced can look written |
| **JRN.6** | Bytes after that chain are an [interrupted write](#torn-or-damaged) or damage, which alerts. If the damage may have taken an acknowledged commit, the store writes nothing and doesn't open that journal | An acknowledged commit is never mistaken for a torn one, and a backup can still fill the hole |
| **JRN.7** | A record names an object by id **and** commitment | A swapped file is caught |
| **JRN.8** | A removal leaves a tombstone for at least 90 days, and longer than its file exists | Clients away on holiday sync instead of starting over |
| **JRN.9** | Object files, old segments and old checkpoints are deleted 7 days or more after what replaced them | A backup may take that long |
| **JRN.10** | An object no journal names is reported and kept | If the journal is what's damaged, it's all there is |
| **JRN.11** | The server's journal records every account's position and chain hash hourly | One account can't be rolled back alone for longer |

## Segment, byte by byte

The [container's](container.md) 96-byte header with purpose `2`, then frames, numbered from 0:

```
frame i = u32 n ‖ AES-256-GCM(seal_key, nonce(i, final), plaintext, associated data = u32 n)
          n = bytes of ciphertext and tag, at most 16 MiB
          final isn't written anywhere: a reader tries 0, then 1
plaintext = u32 length ‖ CBOR ‖ zeros up to a multiple of 256
```

| Frame | Holds |
| --- | --- |
| 0 | [Head](schema.md#journal): account, segment number, writer's term, key epoch, chain hash so far |
| 1 … | Commits. A large one spans frames, all but its last marked `more` |
| Last, `final = 1` | Tail: last commit and chain hash. Then the container's SHA-256 trailer |

A segment gets its name once its head is fsynced, in the first copy before the second, and a commit only when it has both. One ended by a crash or a failed write has no tail or trailer. `chain(0)` is 32 zero bytes; `chain(k) = SHA-256(chain(k−1) ‖ the CBOR of commit k)`, its frames' CBOR joined.

A **checkpoint** is a container with purpose `7`. Its [body](schema.md#journal) is the records that rebuild the state, and the tombstones still kept; its metadata, its commit number, chain hash, and the oldest commit whose tombstones are all still there. The open segment is closed first, so every segment is wholly before a checkpoint or wholly after it. The second copy has the first one's bytes.

## Torn or damaged

The chain starts at the newest checkpoint that verifies, or without any, at segment 1 and commit 1; and each frame is taken from whichever copy it verifies in. A checkpoint with a lower term or key epoch than a file it replaced, if that's still there, is damage and passed over (KEY.9, UPG.2): it isn't newer, whatever its number says. As the first copy is always ahead, a crash can only leave this:

| Copy | May differ from the chain by |
| --- | --- |
| First | Part of one commit, or of the tail, after the chain's end; the second then ends there |
| Second | Lacking part or all of the chain's last commit or of the tail, or a segment without commits, or the newest checkpoint |

The tail here is its frame and the trailer after it. Everything else is damage. Commits may be lost if the second copy goes on after the chain, if only the first does and the second doesn't reach the chain's end, or if a segment or checkpoint that can't be read, or was passed over, comes after it.

A commit whose write failed may be whole in the first copy. The next segment then starts with the same number, and settles that it never happened. That can undo one commit, the last of a segment without a tail.

A segment that isn't the newest can show a failed write too, as nothing makes its copies the same before the next one starts (JRN.3). So the table holds for it, with two differences. It's in both copies even without commits, since one that couldn't be made in both is made again under its number. And its last commit may only be missing from the second copy if the next segment undoes it. If the next segment or a checkpoint counts that commit, it was acknowledged or made good, so it was in both copies, and a second copy without it is damaged.

What's missing from the end of both copies can't be seen here. The position the server's journal holds shows it (JRN.11).

**In a backup** of a running server (BAK.1) each copy was read at a moment of its own. So either may be behind, and both may end in half a commit, which here would be damage. Only [a restore](backup.md#restoring) cuts that off, and says from which account, after which commit and how many bytes. It has to be frames that verify, then at most one that's shorter than it says, and the same in both as far as both go. A whole frame that doesn't verify is damage there too. That holds even if the second copy ends where the chain does: after a power cut a server opens such a journal, and a restore refuses it. Damage that cut both copies short looks the same as a copy made too early.

## Resealing

For a broken suite or a stolen key: write new object files, then a checkpoint **at the same commit number** with the old chain hash and the new commitments, then delete the old files as JRN.9 allows. Clients notice nothing.

## What has to be here

If the index were rebuilt without any of these, clients would notice. [Schema](schema.md#records).

| | |
| --- | --- |
| **Mailboxes** | Id · name · parent · role · subscription · sort order · rights · `UIDVALIDITY` · next UID · the commits that last changed it and its counts |
| **Messages** | Object · thread · when it was received · mailboxes, with a UID and a `\Deleted` mark in each · keywords · the commit that last changed it · who delivered it |
| **Calendars, address books** | Id · name · colour · rights · each resource's name, tag and schedule tag · each person's own colour, alarms and visibility on shared ones |
| **Birthdays** | The contacts this person [hides](../calendar/generated.md#hiding-one), by UID |
| **Scheduling, sending, rules** | Invitations already sent or processed · identities · outbox · Sieve scripts |
| **Memory** | Tombstones, and which commit took what from where · deliveries of the last 30 days, writes of the last day · uploads, for a day at least · objects nothing uses, until their files are gone · incarnation |
| **Server** | Accounts · groups · app passwords · provider grants, sealed again · push subscriptions · edges' deployment checks · every account's position |

## Tokens clients hold

| Protocol | Token | Made from |
| --- | --- | --- |
| IMAP | `HIGHESTMODSEQ`, `MODSEQ` | Commit number |
| JMAP | `state` | Incarnation and commit number |
| DAV | `sync-token`, `CTag` | Incarnation and commit number |

**Incarnation** is random, set when the volume is created and again on every restore. A token from another incarnation, or from a commit that hasn't happened, makes that client start over, and the second case alerts: it means the volume went back in time. So does a token older than the checkpoint's oldest complete commit: JMAP can't calculate changes, DAV refuses the token, and IMAP is told every UID that's gone.

---
<small>Standards: [CONDSTORE and QRESYNC](../../references/imap/rfc7162.txt) · [JMAP](../../references/jmap/rfc8620.txt) · [DAV sync](../../references/webdav/rfc6578.txt) · [CTag](../../references/webdav/caldav-ctag.txt) · Related: [Index](index.md) · [Upgrades](../architecture/upgrades.md)</small>
