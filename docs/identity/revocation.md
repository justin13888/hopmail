# Revocation

> How long someone keeps access after you take it away.

```mermaid
stateDiagram-v2
  direction TB
  Active --> Grace: 15 min check, no clear answer
  Grace --> Active: confirms
  Grace --> Refused: provider says no, or 24 hours
  Active --> Refused: provider says no
  Refused --> Active: later check says yes, or signs in
  Refused --> Suspended: suspend, from any state
  Suspended --> Active: administrator only
```

## Worst case

| After | Provider reachable | Provider unreachable |
| --- | --- | --- |
| `suspend`, run on the server | **At once** | **At once** |
| Disabled at the provider: tokens | 5 minutes | 5 minutes |
| Disabled at the provider: connections opened with a token | 15 minutes | 1 hour |
| Disabled at the provider: push notices | 15 minutes | 24 hours |
| Disabled at the provider: app passwords | 15 minutes; seconds if it sends a logout | 24 hours |
| One app password revoked | **At once** | **At once** |
| Device certificate on a CRL | When the file changes | The same |
| Removed from a group | 15 minutes | 24 hours |

## Invariants

| | | Because |
| --- | --- | --- |
| **REV.1** | Every app password of an account with a provider hangs on one grant its owner gave there, redeemed by hopmail at least every 15 minutes. A [local account's](app-passwords.md#local-accounts) has none | No client is there to be refused |
| **REV.2** | Only `invalid_grant` for that person's grant is a "no". Anything else, `invalid_client` and timeouts included, starts the grace and alerts | An outage, or our own expired credential, isn't a decision about a person |
| **REV.3** | Grace runs from the last "yes", not from the last failure, and is at most 24 hours | Flapping can't extend it |
| **REV.4** | A logout notice means **check now**. It ends the sessions it names; app passwords go only if that check fails | Signing out of a browser shouldn't disconnect a phone |
| **REV.5** | A logout notice counts only if signature, `iss`, `aud`, `iat`, `exp` and event check, it has no `nonce`, and its id is new | Otherwise it's a way to disconnect people |
| **REV.6** | Refusal and suspension both close every connection, push subscription and pending send | Access isn't only sign-in |
| **REV.7** | A refused or suspended account still receives mail | It may be a mistake |
| **REV.8** | Grants are sealed, and useless without hopmail's own client key | A stolen store of grants isn't a way in |
| **REV.9** | If a grant is replaced on use, the new one is stored before anything else happens | Losing it would suspend an innocent person |
| **REV.10** | `suspend` works with the provider down, and neither a later "yes" nor signing in lifts it, only an administrator | It's the emergency brake |
| **REV.11** | A connection opened with a token closes after 1 hour, and at once when the grant is refused. Without a grant to check, it closes when the token expires. Not a setting ([DEC.26](../decisions.md)) | Checking only at the start makes 5 minutes mean days; IMAP can't sign in again on an open connection |
| **REV.12** | An account with a provider gets push only while its grant is live; without a grant, none is sent. A local account gets it until it's suspended | A subscription has no token to expire |

> [!WARNING]
> Whoever can cut hopmail off from the provider buys 24 hours for app passwords already made. The first failure alerts; `suspend` ends it.

## Someone leaves

| Step | Do | Then |
| --- | --- | --- |
| 1 | `suspend`, then disable them at the provider | Nothing opens; mail still arrives |
| 2 | Export their account, or hand it over: IDN.15 binds it to whoever takes it on | Recorded, and visible to administrators |
| 3 | Give their address to another account, or retire it | Retired, it refuses mail, and reusing it warns |
| 4 | [Erase](../storage/keys.md) the account | Final once old backups are gone |

Group calendars, address books and what they put there [stay with the group](groups.md).

<details><summary>Providers, as found on 2026-12-30</summary>

| | Logout notice | When a person is disabled | Mind |
| --- | --- | --- | --- |
| Keycloak | Yes | No notice; the next check refuses | So 15 minutes, not seconds |
| Authentik | Yes, called a preview | Listed as sending a notice | Access tokens aren't bound by DPoP |
| Zitadel | Yes | Undocumented; the next check refuses | No DPoP yet |
| Kanidm | No | The token check refuses; for refresh, unconfirmed | Grants last 16 hours by default: after a longer outage everyone signs in again |

Each needs an automated test, a disabled user against a real instance, before we call it supported.
</details>

---
<small>Standards: [Back-channel logout](../../references/identity/oidc-backchannel.html) · [Introspection](../../references/identity/rfc7662.txt) · [OAuth security](../../references/identity/rfc9700.txt) · Related: [App passwords](app-passwords.md) · [Observing](../operate/observe.md)</small>
