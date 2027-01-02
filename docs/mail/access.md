# Access

> JMAP is the way in. IMAP is kept working for the clients people have.

```mermaid
flowchart LR
  j([JMAP client]) -->|OIDC| J[jmap]
  i([Thunderbird]) -->|OAuth or app password| I[imap]
  a([Apple Mail]) -->|app password| I
  J --> s[(One store<br>one commit counter)]
  I --> s
```

## JMAP

| &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Capability | For |
| --- | --- | --- |
| ![must](../badges/must.svg) | Core · Mail · Submission · Blob | Mail |
| ![must](../badges/must.svg) | [Calendars](../calendar/model.md) · [Contacts](../contacts/model.md) · Sharing | The rest |
| ![must](../badges/must.svg) | Web Push, signed with VAPID and encrypted | No open connection needed |
| ![should](../badges/should.svg) | WebSocket · Quota · Sieve | |
| ![may](../badges/may.svg) | Read receipts · Email push, a draft | Email push puts previews in the notification |

## IMAP

| &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Extensions | Because |
| --- | --- | --- |
| ![must](../badges/must.svg) | `IMAP4rev2` and `IMAP4rev1` | Apple documents only rev1 ([DEC.33](../decisions.md)) |
| ![must](../badges/must.svg) | `CONDSTORE` `QRESYNC` `ENABLE` | Resync costs what changed, not the mailbox. Apple Mail and Thunderbird use the first |
| ![must](../badges/must.svg) | `IDLE` `ESEARCH` `SEARCHRES` `MOVE` `UIDPLUS` `UNSELECT` `NAMESPACE` | Apple calls the first two especially important |
| ![must](../badges/must.svg) | `SPECIAL-USE` `LIST-EXTENDED` `LIST-STATUS` `SASL-IR` `LITERAL+` `ID` | Fewer round trips; the right Sent folder |
| ![should](../badges/should.svg) | `PARTIAL` `UIDONLY` `UIDBATCHES` `MESSAGELIMIT` | Apple Mail switches to a cheaper mode when `UIDONLY`, `PARTIAL`, `UIDBATCHES`, `ENABLE` and `ESEARCH` are all there |
| ![should](../badges/should.svg) | `OBJECTID` `JMAPACCESS` | Same ids on both sides, so a client can move to JMAP |
| ![should](../badges/should.svg) | `UTF8=ACCEPT` `BINARY` `REPLACE` `APPENDLIMIT` `QUOTA` `STATUS=SIZE` · response codes · `$Important` and newer keywords | |
| ![may](../badges/may.svg) | `COMPRESS=DEFLATE` | Phones on slow links |
| ![may](../badges/may.svg) | `SORT` `THREAD` · `ACL`, read only, and `LIST-MYRIGHTS` | |

No `NOTIFY`, `CATENATE`, `URLAUTH` or POP3.

## Invariants

| | | Because |
| --- | --- | --- |
| **ACC.1** | Both protocols show the same mailboxes, messages, ids and keywords | `JMAPACCESS` promises it |
| **ACC.2** | A message in two mailboxes is one JMAP email, and one IMAP message in each | One file, two UIDs |
| **ACC.3** | A UID, once shown, never means another message, not even after a restore | Clients would delete the wrong one |
| **ACC.4** | What a client fetches is byte for byte what arrived, less [INB.12](inbound.md) | Signatures still verify |
| **ACC.5** | JMAP reports changes for at least the 90 days [tombstones live](../storage/journal.md) | The standard asks for 30 |
| **ACC.6** | A push says that something changed, never what, unless the client asked for more | Push services are third parties. Its payload is encrypted either way |
| **ACC.7** | Push addresses are checked before use and dropped when they fail | [ARC.13](../architecture/processes.md) |
| **ACC.8** | `COMPRESS` never spans credentials: it starts after sign-in | Compression leaks what shares its window |
| **ACC.9** | Mail is never rendered here. Clients get parts, with types that stop a browser running them | [DEC.4](../decisions.md) |

Apple Mail has no push from servers like ours: it uses `IDLE` in front and polls behind.

## Limits

Published, so clients adapt: JMAP's core limits, `MESSAGELIMIT`, `APPENDLIMIT`. Per account: requests at once, bytes in flight, results per page. Past one, a client is slowed, then told `LIMIT` or `429` with a time to return.

An account may have 32 sessions open at each front end. On IMAP and JMAP that's 32 connections signed in, and the next sign-in is told `LIMIT` or `429` at once.

An answer counts until the client has it. One that takes nothing of what it was sent for 5 minutes is cut off; a slow one isn't.

---
<small>Sign-in: [App passwords](../identity/app-passwords.md) · [Sign-in](../identity/sign-in.md) · Setup: [Clients](../clients/README.md)</small>

<details><summary>Standards</summary>

| | |
| --- | --- |
| JMAP | [Core](../../references/jmap/rfc8620.txt) · [Mail and submission](../../references/jmap/rfc8621.txt) · [Blob](../../references/jmap/rfc9404.txt) · [Calendars](../../references/jmap/draft-ietf-jmap-calendars-36.txt) · [Contacts](../../references/jmap/rfc9610.txt) · [Sharing](../../references/jmap/rfc9670.txt) · [WebSocket](../../references/jmap/rfc8887.txt) · [Quotas](../../references/jmap/rfc9425.txt) · [Sieve](../../references/jmap/rfc9661.txt) · [Receipts](../../references/jmap/rfc9007.txt), [their format](../../references/message/rfc8098.txt) · [Email push](../../references/jmap/draft-ietf-jmap-emailpush-06.txt) |
| Push | [Web Push](../../references/jmap/rfc8030.txt) · [Encryption](../../references/jmap/rfc8291.txt) · [VAPID](../../references/jmap/rfc8292.txt), [in JMAP](../../references/jmap/rfc9749.txt) |
| IMAP | [rev2](../../references/imap/rfc9051.txt) · [rev1](../../references/imap/rfc3501.txt) · [CONDSTORE, QRESYNC](../../references/imap/rfc7162.txt) · [ENABLE](../../references/imap/rfc5161.txt) · [IDLE](../../references/imap/rfc2177.txt) · [ESEARCH](../../references/imap/rfc4731.txt) · [SEARCHRES](../../references/imap/rfc5182.txt) · [MOVE](../../references/imap/rfc6851.txt) · [UIDPLUS](../../references/imap/rfc4315.txt) · [UNSELECT](../../references/imap/rfc3691.txt) · [NAMESPACE](../../references/imap/rfc2342.txt) · [SPECIAL-USE](../../references/imap/rfc6154.txt) · [LIST-EXTENDED](../../references/imap/rfc5258.txt) · [LIST-STATUS](../../references/imap/rfc5819.txt) · [SASL-IR](../../references/imap/rfc4959.txt) · [Literals](../../references/imap/rfc7888.txt) · [ID](../../references/imap/rfc2971.txt) |
| IMAP, more | [PARTIAL](../../references/imap/rfc9394.txt) · [UIDONLY](../../references/imap/rfc9586.txt) · [UIDBATCHES](../../references/imap/rfc10022.txt) · [MESSAGELIMIT](../../references/imap/rfc9738.txt) · [OBJECTID](../../references/imap/rfc8474.txt), [its revision](../../references/imap/draft-ietf-mailmaint-imap-objectid-bis-09.txt) · [JMAPACCESS](../../references/imap/rfc9698.txt) · [UTF8](../../references/imap/rfc9755.txt) · [BINARY](../../references/imap/rfc3516.txt) · [REPLACE](../../references/imap/rfc8508.txt) · [APPENDLIMIT](../../references/imap/rfc7889.txt) · [QUOTA](../../references/imap/rfc9208.txt) · [STATUS=SIZE](../../references/imap/rfc8438.txt) · [Response codes](../../references/imap/rfc5530.txt) · [$Important](../../references/imap/rfc8457.txt) · [Keywords](../../references/imap/rfc9979.txt) · [COMPRESS](../../references/imap/rfc4978.txt) · [SORT, THREAD](../../references/imap/rfc5256.txt) · [ACL](../../references/imap/rfc4314.txt) · [LIST-MYRIGHTS](../../references/imap/rfc8440.txt) |
| MIME | [Bodies](../../references/message/rfc2045.txt) · [Types](../../references/message/rfc2046.txt) · [Headers](../../references/message/rfc2047.txt) · [Conformance](../../references/message/rfc2049.txt) · [Disposition](../../references/message/rfc2183.txt) · [Parameters](../../references/message/rfc2231.txt) · [Content-ID](../../references/message/rfc2392.txt) · [Base64](../../references/message/rfc4648.txt) |
| HTTP | [Semantics](../../references/http/rfc9110.txt) · [Caching](../../references/http/rfc9111.txt) · [1.1](../../references/http/rfc9112.txt) · [2](../../references/http/rfc9113.txt) · [3](../../references/http/rfc9114.txt) · [WebSocket](../../references/http/rfc6455.txt) · [JSON](../../references/http/rfc8259.txt) · [Structured fields](../../references/http/rfc9651.txt) · [Problems](../../references/http/rfc9457.txt) · [Status codes](../../references/http/rfc6585.txt) · [Immutable](../../references/http/rfc8246.txt) · [Well-known](../../references/http/rfc8615.txt) · [HSTS](../../references/http/rfc6797.txt) · [Basic](../../references/http/rfc7617.txt) · [security.txt](../../references/http/rfc9116.txt) · dates [3339](../../references/http/rfc3339.txt), [9557](../../references/http/rfc9557.txt) |

Apple's list: technote TN3191, pinned in [`references/`](../../references).
</details>
