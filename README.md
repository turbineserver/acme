# acme

Certificates for [turbine](https://github.com/turbineserver/turbine) from an ACME authority such as
Let's Encrypt. Given the names, a contact and a place to keep them, a server gets its certificates,
presents them and renews them by itself, several instances sharing one storage included. Under that is
the protocol's client (RFC 8555), for a program that wants to ask for certificates itself.

```hocon
dependencies {
  acme { git = "github.com/turbineserver/acme", version = "0.0.7" }
  turbine { git = "github.com/turbineserver/turbine", version = "0.0.27" }
}
```

## Automatic certificates

A complete HTTPS server, its certificates from Let's Encrypt:

```avin
import dev.turbineserver.acme.{AutoCertificates, DirectoryStorage}
import dev.turbineserver.turbine.{get, lifecycle, router}

main()
  val certificates = AutoCertificates(
    ["example.com", "www.example.com"],
    "admin@example.com",
    DirectoryStorage("/var/lib/shop/certificates"),
    agreesToTerms = true
  )
  val site = router
    get("/", () -> "Hello over https")
  val table = site.compile().ok.get
  val life = lifecycle([certificates.redirects(), certificates])
  life.run(() -> certificates.serve(table)) match
    Ok(_) -> ()
    Err(e) -> eprintln(e.message)
```

`AutoCertificates` is a turbine `Service` and the `TlsSource` the server presents certificates from.
`serve(table)` serves on port 443 of every address and tells the certificates that the server listens;
`redirects()` is port 80. The certificates' start asks the authority nothing: it takes up those already
stored, so a server whose authority cannot be reached starts and presents them all the same. The first
certificate of a name is asked for once the server listens (a `tls-alpn-01` challenge is answered by
the server itself), or `startDelay` (ten seconds) after the start where nothing says so; a server
started otherwise, `table.serve(…, tls = Some(certificates))`, calls `listening()` itself. Until a name
has a certificate its handshakes are refused, or go to the `fallback`. The stop gives up an order under way, withdraws what was
shown for it and waits for nothing else.

`agreesToTerms = true` says that whoever runs the program has read the authority's terms of service
and agrees to them; with `false` no account is made, and the failure says where the terms are. The
authority is the real Let's Encrypt unless `authority` is another: `authority = LetsEncryptStaging`
while trying a program out. `contact` is an email address, a URL such as `mailto:…`, or `""` for none.

A name is put in lower case and ASCII as a certificate writes it (`hosts` answers them), and each has a
certificate of its own. A wildcard, an IP address or what is no DNS name traps where the certificates are
made.

### The storage

`CertificateStorage` is a trait: texts by key, `read`, `write` (atomic), `remove`, and `lock`. A
`DirectoryStorage(dir)` keeps them as files under `dir`:

| Under `dir` | What it holds |
| --- | --- |
| `authority-<host and path>-<digest>/account.json` | the account's key and URL |
| `…/certificates/<name>.pem` | a certificate's chain and its private key, in one file |
| `…/failures/<name>.json` | the last failed attempts for a name, while they last |
| `…/challenges/<name>.json` | the challenge being shown for a name |
| `locks/…` | the lock files |

Each authority has its own directory, so a staging certificate is never taken for a real one. A user
name and password in the authority's URL are not part of the readable name. Every
file is `0600` from the moment it exists, a replaced one included, and every directory made is `0700`
(a `dir` that was already there keeps its permissions). A file is written beside its place, synced, and
renamed over it, so a reader or a crash sees the old text or the new, never part of one. A name long
enough to make too long a file name goes by its digest. A key that could lead out of `dir` is refused.

What cannot be read, a certificate whose key is not its own or is for another name, a broken account
or failure record, is told of as `Damaged`, once, and a new certificate (or account) is asked for in its
place; it never traps.

### Several instances

Instances given the same storage, on one machine or on several sharing a file system with its locks,
share the account, the certificates and the challenges. One at a time holds a name's lock and asks for
its certificate; having taken the lock it reads the storage again, and uses what another just stored.
Every instance looks every `interval` (a minute) and takes up a certificate another stored, with no
restart. A challenge is in the storage, so whichever instance the authority reaches answers it.

### Which challenges

`kinds` are the challenges answered, the preferred first: `[TlsAlpn01]` unless given, which needs the
server on port 443 of every name. With `Http01` the authority asks port 80, which `redirects()`
answers, or any server whose handler is wrapped by `answering(next)`.

### What a handshake is presented

The certificate of the name the client asks for; to a client offering only `acme-tls/1`, the challenge's
certificate for that name. A name it has no certificate for, or none, is refused, or goes to `fallback`,
another `TlsSource`, where one is given. A renewed certificate is presented from the next handshake on;
connections already open go on with the one they began with.

### Renewal and failures

A certificate is renewed when about a third of its lifetime is left (between 30 and 36 per cent, drawn
for each), so a certificate of 90 days is renewed some 60 days in, one of six days some four days in, and
instances and names do not all ask at once. A failed attempt keeps the current certificate presented,
and the next waits `firstRetry` (five minutes), then twice as long each time up to `longestRetry` (six
hours), with up to a quarter more at random; where the authority says how long to wait, a
`RateLimited` or `Refused` error's `retryAfter`, the wait is at least that. The attempt is recorded in
the storage before the authority is asked, so a program that crashes in the middle and starts again
counts it as failed and asks no sooner; every instance waits for the same time. A failure recorded by a
clock more than an hour ahead is not believed.

### Status and events

`status()` answers a `CertificateStatus` for each name: the dates of the certificate presented, when it
is renewed, the last `CertificateFailure` (its reason, attempts, when it failed and when the next is),
and a storage problem while there is one. `allValid()` says whether every name has a certificate valid
now, for a health check. `onEvent` is given each `CertificateEvent`: `Obtained`, `PickedUp`, `Failed`
(with the client's `AcmeError`), `Damaged` and `StorageFailed`; unless given, `logEvent` writes them
to the log, trouble as warnings. Neither holds a private key, nor does anything else shown. An error or
event that names a URL shows `***` for its user name and password; the error's own fields hold the URL
as it was given.

```avin
val certificates = AutoCertificates(
  ["example.com"],
  "admin@example.com",
  DirectoryStorage("/var/lib/shop/certificates"),
  agreesToTerms = true,
  authority = LetsEncryptStaging,
  kinds = [TlsAlpn01, Http01],
  fallback = Some(usual),
  onEvent = (e: CertificateEvent) ->
    logEvent(e)
    if e.isTrouble then eprintln(s"page the operator: $e")
)
```

`check()` looks at every certificate at once, as the service does every `interval`. `clientOf` makes
the client, for a proxy or a private authority's root; `clock` is the time the certificates are held
against.

### Port 80

`redirects(host, port, httpsPort)` is a resource for the lifecycle serving port 80. It answers
`http-01` challenges and sends every other request to the same name, path and query by https with
`308 Permanent Redirect`, which keeps the method and body, as a form posted to the old address needs
(`301` lets a client turn a `POST` into a `GET`). The redirect is only ever to one of the names: a
request whose `Host` is none of them is answered `421 Misdirected Request` rather than sent where it
says. A path under `/.well-known/acme-challenge/` that is no challenge shown is `404`.

`serve(table, host, port, listen)` and `redirects(host, port, httpsPort, listen)` take `listen` for how
the server binds, the engine's `ServerListen` unless given others. The restart recipe of turbine's
lifecycle guide works with the same `listen` on both servers: a new instance binds port 443 and port 80
while the old one still holds them.

```avin
val sharing = ListenOptions(reusePort = true, connections = ServerListen.connections)
_ = certificates.serve(table, listen = sharing)
val redirects = certificates.redirects(listen = sharing)
```

Keeping `ServerListen.connections` keeps the engine's socket settings (no delay, keep-alive);
`ListenOptions(reusePort = true)` alone drops them.

`redirecting(httpsPort)` and `answering(next)` are the two handlers, for a port 80 server of the
program's own.

## The client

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
    Err(e) -> eprintln(e.toString)
```

A real program keeps both keys: the account's names the account from then on, and the certificate's is
what a `TlsServer` needs beside `chain.toPem()`. `LetsEncryptStaging` is the authority to try a
program against, its certificates trusted by nothing; `LetsEncrypt` is the real one, and
`Authority(url)` any other, by its directory's URL.

### The account

- `register(contacts, agreesToTerms)` makes the account of the client's key, or answers the one it
  has. `agreesToTerms = true` says that whoever runs the program has read the authority's terms, which
  `termsOfService()` answers the URL of, and agrees to them; with `false`, an authority that has terms
  makes no account and the error is `TermsNotAgreed`.
- `findAccount()` answers the account the key already has, or `None`, and makes none.

The account's key is a P-256 key, and is never the certificate's.

### Challenges

For each name the authority does not already take as the account's, `obtain` picks a challenge of the
first of the responder's `kinds` the authority offers, and gives it to `present`. The authority is told
to look once all are presented. Each is given to `withdraw` before `obtain` answers, whatever it
answers, and when the calling thread is cancelled.

| Kind | What to show |
| --- | --- |
| `Http01` | `challenge.keyAuthorization`, for a `GET` of `challenge.path` on port 80 of `challenge.name` |
| `TlsAlpn01` | `challenge.certificate(key)`, to a TLS client that asks for `challenge.name` and offers only `acme-tls/1`, on port 443 |

### Limits

`timeLimit`, five minutes unless given, bounds each call, the waiting included, and `requestTimeout`
each request. While the authority has not decided it is asked again every `pollInterval`, or less
often where its `Retry-After` says so; a wait that would pass the time limit is not begun. A response
is at most `maxResponseBytes` long. The time a responder takes counts, but is not cut short.

`tls` adds to the authorities the client trusts, `tls = TlsClient().trust(rootPem)`, for a private ACME
authority with a root of its own, and `proxy` says what proxy its requests go by. An authority reached
by `https` is only ever asked by `https`, whatever URLs it gives.

### Errors

Every failure is an `AcmeError`, to match on or to show. Among them:

- `AuthorizationFailed(names)`: the names the authority did not accept, all of them, each with the
  authority's `Problem`: its kind, its sentence and its subproblems.
- `RateLimited(problem, retryAfter)`: the authority is asked too often, and how long it says to wait.
- `Refused(problem, retryAfter)`: any other refusal; `problem.isAcme("caa")` tells ACME's own apart.
- `TimeLimitPassed(doing)`, `HttpFailed(url, error)` and `BadReply(url, reason)`.

No error holds a private key.

## Checking against Pebble

`avin test` needs no authority. `checks/pebble` checks `AutoCertificates` end to end against
[Pebble](https://github.com/letsencrypt/pebble), Let's Encrypt's test authority, which validates every
challenge for real: a certificate over `tls-alpn-01`, one over `http-01` through `answering` and
`redirecting`, each presented to a TLS client, both taken up from a `DirectoryStorage` by a second start
with no new order, and one of 90 seconds renewed. Unpack a Pebble release's `pebble` and
`pebble-challtestsrv` into one directory and run

```sh
checks/pebble/run.sh <that directory>
```

The certificate each TLS client is presented is read through the connection's `peerCertificates`, with
no external tool, and the private authority Pebble's API is served under is made in Avin
(`selfSigned` and `issued`), so no `openssl` is needed at all. It downloads nothing, binds to
127.0.0.1 alone (ports 14000, 15000, 8053, 8055, 15443 and 15080), stops what it started by PID and prints `PASS: acme against pebble`.

## What it does not do

The client keeps nothing and serves nothing; `AutoCertificates` does both. Neither answers a DNS-01
challenge, so a wildcard name is refused, as `WildcardName`, before the
authority is asked, and an IP address is refused as `UnusableName`. Accounts that need an external
binding, revocation, the choice of an alternate chain, ARI (the authority's own renewal window) and
OCSP stapling are not there either. `AutoCertificates` asks for a certificate of each name alone, never
one for several, and does not keep its storage tidy of names it no longer has. `DirectoryStorage` keeps
the keys unencrypted, readable by the program's user. Its locks are tested on macOS; on a network file
system they are as good as the file system's own.
