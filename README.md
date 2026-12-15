# acme

Certificates for [turbine](https://github.com/turbineserver/turbine) from an ACME authority such as
Let's Encrypt. This is the protocol's client (RFC 8555): given an account's key and a list of DNS
names, it registers the account, shows the authority that the names are the program's, and answers
with the certificate chain.

```hocon
dependencies {
  acme { git = "github.com/turbineserver/acme", version = "0.0.1" }
}
```

## Using it

An `AcmeClient` speaks to one authority for one account key, and a `ChallengeResponder` shows what the
authority asks to see. This one shows HTTP-01 challenges, as pages served on port 80:

```avin
import avin.crypto.{EcP256Key, PrivateKey, generatePrivateKey}
import avin.net.http
import avin.net.http.{Handler, Response}
import avin.threads.Mutex
import dev.turbineserver.acme.{
  AcmeClient, AcmeError, CertificateChain, Challenge, ChallengeKind, ChallengeResponder, Http01, LetsEncryptStaging
}

// Shows HTTP-01 challenges: each one's page, by its path.
class Pages(): ChallengeResponder
  private val shown = Mutex(Vector.empty[(string, string)]())

  override kinds -> Vector[ChallengeKind] = [Http01]

  override present(challenge: Challenge) -> Result[unit, string]
    _ = shown.update(all -> all :+ (challenge.path, challenge.keyAuthorization))
    Ok(())

  override withdraw(challenge: Challenge)
    _ = shown.update(all -> all.filter(p -> p.0 != challenge.path))

  // The handler to serve on port 80 of every name.
  handler() -> Handler
    val pages = shown
    r -> pages.get().find(p -> p.0 == r.path) match
      Some((_, text)) -> Response.text(200, text)
      None -> Response.text(404, "Not Found")

certificateFor(client: AcmeClient, key: PrivateKey, pages: Pages) -> Result[CertificateChain, AcmeError]
  val account = client.register(["mailto:admin@example.com"], agreesToTerms = true)?
  client.obtain(account, key, ["example.com", "www.example.com"], pages)

main()
  val pages = Pages()
  val server = http.serve("0.0.0.0", 80, pages.handler()).ok.get
  defer server.shutdown()
  val client = AcmeClient(LetsEncryptStaging, generatePrivateKey(EcP256Key))
  certificateFor(client, generatePrivateKey(EcP256Key), pages) match
    Ok(chain) -> println(s"a certificate until ${chain.notAfter}:\n${chain.toPem()}")
    Err(e) -> eprintln(e.toString())
```

A real program keeps both keys: the account's names the account from then on, and the certificate's is
what a `TlsServer` needs beside `chain.toPem()`. `LetsEncryptStaging` is the authority to try a
program against, its certificates trusted by nothing; `LetsEncrypt` is the real one, and
`Authority(url)` any other, by its directory's URL.

## The account

- `register(contacts, agreesToTerms)` makes the account of the client's key, or answers the one it
  has. `agreesToTerms = true` says that whoever runs the program has read the authority's terms, which
  `termsOfService()` answers the URL of, and agrees to them; with `false`, an authority that has terms
  makes no account and the error is `TermsNotAgreed`.
- `findAccount()` answers the account the key already has, or `None`, and makes none.

The account's key is a P-256 key, and is never the certificate's.

## Challenges

For each name the authority does not already take as the account's, `obtain` picks a challenge of the
first of the responder's `kinds` the authority offers, and gives it to `present`. The authority is told
to look once all are presented. Each is given to `withdraw` before `obtain` answers, whatever it
answers, and when the calling thread is cancelled.

| Kind | What to show |
| --- | --- |
| `Http01` | `challenge.keyAuthorization`, for a `GET` of `challenge.path` on port 80 of `challenge.name` |
| `TlsAlpn01` | `challenge.certificate(key)`, to a TLS client that asks for `challenge.name` and offers only `acme-tls/1`, on port 443 |

## Limits

`timeLimit`, five minutes unless given, bounds each call, the waiting included, and `requestTimeout`
each request. While the authority has not decided it is asked again every `pollInterval`, or less
often where its `Retry-After` says so; a wait that would pass the time limit is not begun. A response
is at most `maxResponseBytes` long. The time a responder takes counts, but is not cut short.

`tls` adds to the authorities the client trusts, `tls = TlsClient().trust(rootPem)`, for a private ACME
authority with a root of its own, and `proxy` says what proxy its requests go by. An authority reached
by `https` is only ever asked by `https`, whatever URLs it gives.

## Errors

Every failure is an `AcmeError`, to match on or to show. Among them:

- `AuthorizationFailed(names)`: the names the authority did not accept, all of them, each with the
  authority's `Problem`: its kind, its sentence and its subproblems.
- `RateLimited(problem, retryAfter)`: the authority is asked too often, and how long it says to wait.
- `Refused(problem, retryAfter)`: any other refusal; `problem.isAcme("caa")` tells ACME's own apart.
- `TimeLimitPassed(doing)`, `HttpFailed(url, error)` and `BadReply(url, reason)`.

No error holds a private key.

## What it does not do

It keeps nothing: the keys, the account and the certificate are the program's to store, and a
certificate is the program's to ask for again before `chain.notAfter`. It serves nothing: a responder
does. It answers no DNS-01 challenge, so a wildcard name is refused, as `WildcardName`, before the
authority is asked, and an IP address is refused as `UnusableName`. Accounts that need an external
binding, revocation and the choice of an alternate chain are not there either.
