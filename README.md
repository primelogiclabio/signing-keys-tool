# Signing Keys Tool

A small command line tool that creates and checks **key pairs for digital signatures**, one pair per environment or
per client. Use the pairs wherever one app signs and others verify: JWTs, webhook payloads, license files and the like.
A pair is **RSA** (SHA256withRSA, which JWTs call RS256) or, with `--type ml-dsa`, **ML-DSA**, the post-quantum
signature standard (FIPS 204). It is one Java program with no dependencies. It needs a JDK to run, and it does not need
OpenSSL.

It also makes **OpenPGP keys** (`--type openpgp`), the kind Maven Central requires: every file of a release is signed
with one, and Central checks the signatures against the public key on a keyserver. See
[OpenPGP keys for Maven Central](#openpgp-keys-for-maven-central).

## What it does

- **`generate`** writes a private key and a public key as PEM files, in a folder for the environment (and the client,
  when there is one), and a self-signed certificate that records when the pair **expires** (5 years by default). It
  reads the files back and checks them, so it never reports a pair it could not load. If the files already exist it
  stops and changes nothing, unless you pass `--force`. It limits the private key file to its owner.
- **`check`** reads a pair back, signs a test string with the private key and checks the signature with the public
  key. It prints the **fingerprint** of the public key, so you can confirm that two places hold the same one. It also
  prints the **expiry**, warns when 30 days or fewer are left, and fails once the key has expired.
- **`generate --type ml-dsa`** makes a post-quantum pair in the same three files. `check` tells it from an RSA pair by
  itself. See [Post-quantum pairs: ML-DSA](#post-quantum-pairs-ml-dsa).
- **RSA pairs follow NIST's deadlines:** NIST deprecates RSA signatures after 2030 and disallows them after 2035, so
  `generate` warns about an RSA pair that is still valid in 2031 and refuses one that would be valid in 2036. See
  [RSA and the NIST deadlines](#rsa-and-the-nist-deadlines).
- **`generate --type openpgp`** and **`check --type openpgp`** do the same for an OpenPGP key that signs Maven Central
  releases: a public and a passphrase-protected secret `.asc` file, which GnuPG imports as they are.

### Why not just use keytool or OpenSSL?

`keytool` makes key pairs, but it keeps them inside a keystore and has no command that exports the private key as a
PEM file. OpenSSL can write the files, but it is often missing on Windows servers, and the commands for a PKCS#8
private key, a matching public key and a certificate are easy to get subtly wrong. This tool uses the JDK's own
`keytool` for the one step plain Java cannot do (signing the certificate), writes the standard PEM files itself, and
adds what neither tool does: a folder per environment and client, no accidental overwrites, a private key limited to
its owner, a read-back check, a fingerprint to compare copies, and expiry warnings.

## Requirements

- **Java, with `keytool`**, to run it. `keytool` comes with a standard JDK or JRE, next to `java`. `generate` uses it to
  sign the certificate. A stripped-down runtime may not have it, and `generate` then says so. There are two jars:

  | Jar | Runs on |
  |---|---|
  | `signing-keys-tool-X.Y.Z.jar` | Java 21 and later |
  | `signing-keys-tool-X.Y.Z-jdk8.jar` | Java 8 to 20 (and later) |

  They do the same thing; only the Java they are compiled for differs. **ML-DSA pairs need Java 24 or later, or
  Java 21 from update 21.0.13** (October 2026), with either jar, because those are the Javas that have ML-DSA. On any
  other Java, RSA and OpenPGP keys work and `--type ml-dsa` says which Java it needs.
- **Maven**, only to build it yourself.
- **Windows or Linux.** The jars are the same on both.

## Download

Releases are published to `https://repo.primelogiclab.io/releases`, which anyone can read without signing in. There
are two jars (see [Requirements](#requirements)): `1.2.0` for Java 21 and later, and `1.2.0-jdk8` for Java 8 to 20.
Save the jar as `signing-keys-tool.jar`, the name the launchers look for, and take the launcher for your system from
the release's tag:

```
curl -fL -o signing-keys-tool.jar https://repo.primelogiclab.io/releases/io/primelogiclab/tools/signing-keys-tool/1.2.0/signing-keys-tool-1.2.0.jar
curl -fL -o signing-keys-tool.sh https://raw.githubusercontent.com/primelogiclabio/signing-keys-tool/v1.2.0/signing-keys-tool.sh
chmod +x signing-keys-tool.sh
```

On Windows, in PowerShell:

```
Invoke-WebRequest https://repo.primelogiclab.io/releases/io/primelogiclab/tools/signing-keys-tool/1.2.0/signing-keys-tool-1.2.0.jar -OutFile signing-keys-tool.jar
Invoke-WebRequest https://raw.githubusercontent.com/primelogiclabio/signing-keys-tool/v1.2.0/signing-keys-tool.cmd -OutFile signing-keys-tool.cmd
```

On Java 8 to 20, take the `-jdk8` jar instead:
`https://repo.primelogiclab.io/releases/io/primelogiclab/tools/signing-keys-tool/1.2.0-jdk8/signing-keys-tool-1.2.0-jdk8.jar`.

The Maven coordinates are `io.primelogiclab.tools:signing-keys-tool:1.2.0` and `...:1.2.0-jdk8`. Each file has an
`.asc` signature and a `.sha1` checksum next to it. What each version changed is in [CHANGELOG.md](CHANGELOG.md).
Before 1.2.0 there was a single jar, for Java 8 and later.

## Build

```
mvn package
```

This compiles the code, runs the tests and builds `target/signing-keys-tool-<version>.jar`. It also copies that jar to
`signing-keys-tool.jar` in the project folder, where the launchers look for it.

Which jar you get depends on the JDK that runs Maven:

| JDK | Jar | Note |
|---|---|---|
| 21 or later | `X.Y.Z` (Java 21) | On a JDK with ML-DSA (24 or later, or 21.0.13 or later) the ML-DSA tests run too. |
| 21 or later, with `-Pjdk8` | `X.Y.Z-jdk8` (Java 8) | |
| 8 | `X.Y.Z-jdk8` (Java 8) | The `jdk8` profile turns on by itself. The ML-DSA tests are skipped. |

## Use

Run it any one of three ways. They do the same thing.

| Where | Command |
|---|---|
| Any system, plain Java | `java -jar signing-keys-tool.jar <command> ...` |
| Windows launcher | `signing-keys-tool.cmd <command> ...` |
| Linux and macOS launcher | `./signing-keys-tool.sh <command> ...` |

The launchers find the jar next to the script, so you can run them from any folder. If the `.sh` file is not
executable, run `chmod +x signing-keys-tool.sh` once.

For example:

```
java -jar signing-keys-tool.jar generate --env prod                           writes <tmp>/signing-keys/prod/signing-private.pem and signing-public.pem
java -jar signing-keys-tool.jar generate --env prod --out keys                writes keys/prod/signing-private.pem and signing-public.pem
java -jar signing-keys-tool.jar generate --env prod --client acme --out keys  writes them in keys/prod/acme
java -jar signing-keys-tool.jar generate --env qa --days 365 --out keys       a pair that is valid for one year
java -jar signing-keys-tool.jar check keys/prod/acme                          reads them back and checks them
```

Use `keys\prod` on Windows. The commands below are written as `signing-keys-tool <command>`. Read that as any one
of the three ways.

### generate

```
signing-keys-tool generate --env <environment> [--client <client>] [--out <folder>]
                           [--name <file prefix>] [--bits 2048|3072|4096] [--days <days>] [--force]
signing-keys-tool generate --type ml-dsa --env <environment> [--level 44|65|87] [--client <client>]
                           [--out <folder>] [--name <file prefix>] [--days <days>] [--force]
```

| Option | Meaning | Default |
|---|---|---|
| `--env` | The environment the pair is for, such as `dev`, `qa` or `prod`. Required. | none |
| `--client` | The client the pair is for, when each client has its own pair. | none |
| `--out` | The folder to write under. | `signing-keys`, in the Java temp folder (`java.io.tmpdir`) |
| `--name` | The start of the file names. | `signing` |
| `--type` | `rsa` or `ml-dsa` (or `openpgp`, [below](#openpgp-keys-for-maven-central)). | `rsa` |
| `--bits` | The RSA key size. | `3072` |
| `--level` | The ML-DSA level: `44`, `65` or `87`. | `65` |
| `--days` | How many days the pair is valid, from 1 to 3650. An RSA pair must end by 2035. | `1825` (5 years) |
| `--force` | Replace files that already exist. | off |

It writes `<out>/<env>[/<client>]/<name>-private.pem`, `<name>-public.pem` and `<name>-cert.pem`, and prints the full
path of each file.
Without `--out` that is under the Java temp folder, such as `C:\Users\<you>\AppData\Local\Temp` on Windows or `/tmp`
on Linux. Pass `--out` to write somewhere else. Move the private key to its final place, because the temp folder is
not a place to keep it.

`--env`, `--client` and `--name` become folder and file names. They may hold letters, digits, `.`, `_` and `-`, must
start with a letter or digit, and can be 64 characters long. Anything else, such as `..` or a slash, is refused.

### check

```
signing-keys-tool check <folder> [--type rsa|ml-dsa] [--name <file prefix>]
signing-keys-tool check --env <environment> [--client <client>] [--out <folder>] [--type rsa|ml-dsa] [--name <file prefix>]
```

It tells an RSA pair from an ML-DSA pair by the public key. With `--type` it fails when the pair is the other kind.

- **Both files present:** it signs a test string with the private key and checks the signature with the public key.
  It prints `pair OK`, or fails if the keys are not a pair.
- **Public key only:** it checks that the public key loads and says that no pair was checked.
- **Public key missing:** it fails.

It prints the fingerprint either way: the SHA-256 of the public key, as 64 lowercase hex characters. It is the same
value as:

```
openssl pkey -pubin -in signing-public.pem -outform DER | openssl dgst -sha256
```

(`openssl pkey` reads an ML-DSA key from OpenSSL 3.5 on; `openssl rsa -pubin` gives the same for an RSA key.)

**The expiry.** When `<name>-cert.pem` is there, `check` also reads it:

- It prints `expires      2031-10-08 (1825 days left)`.
- With **30 days or fewer** left it still exits 0, and adds a line on the error output:
  `warning: the key expires on 2026-10-30, in 21 days. Plan a new pair.`
- Once the key has **expired** it fails with exit code 1.
- If the certificate is for a different public key, it fails.
- With no certificate it prints `expires      unknown` and still passes.

The certificate works without the private key, so copy it next to the public key on the apps that verify signatures,
and `check` can warn there too.

### The files

| File | Format | Who should hold it |
|---|---|---|
| `<name>-private.pem` | PKCS#8, first line `-----BEGIN PRIVATE KEY-----`, no password | The one app that signs |
| `<name>-public.pem` | X.509 SubjectPublicKeyInfo, first line `-----BEGIN PUBLIC KEY-----` | Every app that verifies signatures |
| `<name>-cert.pem` | Self-signed X.509 certificate for the public key, first line `-----BEGIN CERTIFICATE-----`. It holds the expiry. | Anyone who runs `check` on a copy of the public key |

The two key files have no expiry in them. The certificate is a separate file.

**What the expiry does and does not do.** Nothing enforces it when a signature is verified. An app that loads only the
two key files, as most do, keeps accepting signatures from an expired key. The expiry is there so that `check` can tell you to
replace the pair in time. A pair made without a certificate, by another tool for example, cannot be given one. Generate
a new pair to get an expiry.

A private key in the older PKCS#1 form (`-----BEGIN RSA PRIVATE KEY-----`) does not load. `check` says so and prints
the OpenSSL command that converts it.

Never commit a private key. `keys/`, `*.pem` and `*.asc` are in this repository's `.gitignore`.

### Post-quantum pairs: ML-DSA

A quantum computer large enough to run Shor's algorithm would let anyone who has an RSA public key forge signatures
with it. ML-DSA (FIPS 204, the module-lattice signature standard) is NIST's replacement. The JDK has it from Java 24,
and Java 21 has it from update 21.0.13
([release notes](https://www.oracle.com/java/technologies/javase/21-0-13-relnotes.html)). `--type ml-dsa` makes an
ML-DSA pair the same way as an RSA one: the same three files, the same checks, no extra library.

```
signing-keys-tool generate --type ml-dsa --env prod --out keys
signing-keys-tool generate --type ml-dsa --level 87 --env prod --client acme --out keys
signing-keys-tool check keys/prod
```

| Level | Parameter set | Public key | Signature | Use it for |
|---|---|---|---|---|
| `44` | ML-DSA-44 | 1,312 bytes | 2,420 bytes | Small keys and signatures, NIST security category 2 |
| `65` (default) | ML-DSA-65 | 1,952 bytes | 3,309 bytes | The general choice, category 3 |
| `87` | ML-DSA-87 | 2,592 bytes | 4,627 bytes | The highest level, category 5; what the NSA's CNSA 2.0 asks for |

The files are standard: the private key is PKCS#8 and the public key X.509 SubjectPublicKeyInfo, with the ML-DSA OIDs
(2.16.840.1.101.3.4.3.17, .18 and .19). The certificate is signed with ML-DSA at the same level.

**What the apps need.** An app signs and verifies with the JDK's own classes, on Java 24 or later or Java 21.0.13
or later:

```java
KeyFactory factory = KeyFactory.getInstance("ML-DSA");
PrivateKey privateKey = factory.generatePrivate(new PKCS8EncodedKeySpec(derOf("signing-private.pem")));
PublicKey publicKey = factory.generatePublic(new X509EncodedKeySpec(derOf("signing-public.pem")));

Signature signer = Signature.getInstance("ML-DSA");   // the level comes from the key
signer.initSign(privateKey);
signer.update(payload);
byte[] signature = signer.sign();
```

On any other Java, an app needs a library that has ML-DSA, such as Bouncy Castle. In JWTs the `alg` is `ML-DSA-44`,
`ML-DSA-65` or `ML-DSA-87`, from the IETF's *ML-DSA for JOSE and COSE*; JWT libraries are only beginning to support it,
so check yours before you switch.

**Moving from RSA.** A pair is either RSA or ML-DSA, and an app that verifies has to know which. To change over without
a gap, make the ML-DSA pair beside the RSA one with its own `--name` (`--name signing-pq`), have the verifying apps
accept both, switch the signing app to ML-DSA, then retire the RSA pair.

**Not covered yet:** SLH-DSA (FIPS 205, hash-based signatures) is not in the JDK, and this tool adds no libraries.
Composite RSA+ML-DSA keys in one file are not in the JDK either.

### RSA and the NIST deadlines

NIST's transition plan, [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), **deprecates** RSA signatures after
2030 (still allowed, after a risk review) and **disallows** them after 2035, at every key size. The tool follows it:

- `generate` **warns** when an RSA pair is still valid in 2031, as a pair made now with the default 5 years is. The
  warning gives the `--days` that ends the pair in 2030.
- `generate` **refuses** an RSA pair that would still be valid in 2036 (exit code 2) and says the most `--days` it
  allows. Without `--days`, it shortens the pair to end in 2035 instead, and says so.
- `check` **warns** about every RSA pair from 2031 on. It still exits 0, because the pair still works.
- The default key size is **3072 bits** (128-bit security). 2048 bits is still allowed.

ML-DSA pairs have none of these limits. OpenPGP keys (below) are RSA too but are not limited, because the tools that
use them do not take post-quantum keys yet.

### OpenPGP keys for Maven Central

Maven Central does not take the PEM pair. It wants a detached OpenPGP signature (`<file>.asc`) next to every file of a
release, and it checks them against a public key that it finds on a public keyserver. `--type openpgp` makes that
key.

```
signing-keys-tool generate --type openpgp --env <environment> --uid "Name <email>" [--client <client>]
                           [--out <folder>] [--name <file prefix>] [--bits 3072|4096] [--days <days>] [--force]
```

For example:

```
signing-keys-tool generate --type openpgp --env release --out keys --uid "Example Releases <releases@example.com>"
```

It writes two ASCII-armored files in `<out>/<env>[/<client>]`:

| File | What it is | Who should hold it |
|---|---|---|
| `<name>-openpgp-public.asc` | The public key (`-----BEGIN PGP PUBLIC KEY BLOCK-----`) | The keyserver, and anyone who verifies |
| `<name>-openpgp-secret.asc` | The secret key, encrypted with your passphrase (`-----BEGIN PGP PRIVATE KEY BLOCK-----`) | Whoever runs the release, such as your CI |

The key is an RSA OpenPGP v4 key, 4096 bits unless `--bits 3072`, that can certify and sign. The user ID and the
expiry (`--days`, 5 years by default) are in its self-signature, so there is no certificate file. The secret key is
protected the way GnuPG protects its own exports (S2K usage 254, iterated and salted SHA-256, AES-256). The secret
file is limited to its owner, `--force` is needed to replace either file, and the key is read back and decrypted
before `generate` reports it.

**The passphrase** is never a command-line argument. The tool takes it from the `SIGNING_KEYS_PASSPHRASE` environment
variable or, when that is not set, asks for it twice at the console without echoing it. It never prints it. Keep it
somewhere safe, apart from the secret key: without it the key cannot sign.

**Check** the key, or any RSA `.asc` key, including one exported from GnuPG:

```
signing-keys-tool check --type openpgp keys/release
signing-keys-tool check keys/release/signing-openpgp-public.asc
```

It prints the v4 **fingerprint** (40 hex digits, the ones `gpg --fingerprint` shows in groups), the key ID, the user ID and
the **expiry**, warns when 30 days or fewer are left and fails once the key has expired or been revoked. When the
secret key is there and the passphrase is available (the variable, or a console), it decrypts the secret key and
signs a test string with it; otherwise it only checks that the secret key is for the same key.

**Upload the public key.** The tool does not talk to keyservers. Use GnuPG:

```
gpg --import keys/release/signing-openpgp-public.asc
gpg --keyserver keyserver.ubuntu.com --send-keys <fingerprint>
```

`generate` and `check` print the fingerprint and the exact `--send-keys` line. Central also looks on
`keys.openpgp.org`; you can upload `signing-openpgp-public.asc` at <https://keys.openpgp.org/upload>, and that server
publishes the user ID only after you confirm the email it sends. It can take a few minutes before a keyserver answers
for a new key. Check with `gpg --keyserver keyserver.ubuntu.com --recv-keys <fingerprint>`.

**Sign releases.** Import the secret key where the release runs, and let the `maven-gpg-plugin` do the signing:

```
gpg --batch --import keys/release/signing-openpgp-secret.asc
```

GnuPG keeps the passphrase protection on import, and asks for the passphrase when it signs. In CI, keep the secret
file and the passphrase in the CI's secrets, and pass the passphrase to the plugin through its
`MAVEN_GPG_PASSPHRASE` environment variable.

**Renew** before it expires: `gpg --quick-set-expire <fingerprint> 2y`, then send the key to the keyserver again.
Signatures Central already accepted stay valid.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Done |
| 1 | The work failed: a file exists, a key does not load, the pair does not match, the key has expired |
| 2 | The command line is wrong. The tool prints the usage text. |

The launchers pass these codes through.

## Releasing

Pushing a `vX.Y.Z` tag runs [.github/workflows/release.yml](.github/workflows/release.yml). It builds both jars, runs
the tests, signs every file and deploys, for each jar, the jar, the pom, a sources jar and a javadoc jar to
`https://repo.primelogiclab.io/releases`:

| Version | Built on | For |
|---|---|---|
| `X.Y.Z-jdk8` | JDK 8 | Java 8 to 20 |
| `X.Y.Z` | JDK 25, compiled for Java 21; the ML-DSA tests must pass | Java 21 and later |

The two run one after the other, the Java 8 jar first. The repository refuses redeploys, so a version, once released,
is never replaced.

The version in `pom.xml` is `<revision>` plus `<changelist>`: `1.2.0` plus `-SNAPSHOT` between releases, and the
`jdk8` profile makes it `-jdk8-SNAPSHOT`. The release sets both from the tag.

1. On a branch, make sure `<revision>` in `pom.xml` is the release, `X.Y.Z` (the workflow refuses a tag that doesn't
   match it). Add the version to [CHANGELOG.md](CHANGELOG.md) and update the version in this README's Download section
   and in [docs/signing-keys-tool.md](docs/signing-keys-tool.md). Merge it.
2. Tag the merge commit on `main` and push the tag:

   ```
   git tag -a vX.Y.Z -m "signing-keys-tool X.Y.Z"
   git push origin vX.Y.Z
   ```

3. Watch the Release run in the Actions tab. When it is green the files are public under
   `https://repo.primelogiclab.io/releases/io/primelogiclab/tools/signing-keys-tool/X.Y.Z/` and `.../X.Y.Z-jdk8/`.
4. Set `<revision>` to the next version, so builds from `main` are snapshots of it.

The workflow needs four repository secrets: `REPO_TOKEN_NAME` and `REPO_TOKEN_SECRET` (a Reposilite token with write
access to `/releases/io/primelogiclab/tools/signing-keys-tool`), and `GPG_PRIVATE_KEY` and `GPG_PASSPHRASE` (the
ASCII-armored OpenPGP secret key that signs releases, and its passphrase). If an upload breaks off halfway, delete that
version's files in the Reposilite dashboard before re-running the job.

To try a release build without uploading or signing anything, one per jar:

```
mvn -Prelease clean deploy -Dchangelist= -Dgpg.skip -DaltDeploymentRepository=local::file:///tmp/signing-keys-tool-repo
mvn -Prelease,jdk8 clean deploy -Dchangelist=-jdk8 -Dgpg.skip -DaltDeploymentRepository=local::file:///tmp/signing-keys-tool-repo
```

**Snapshots** go to `https://repo.primelogiclab.io/snapshots` with a plain `mvn deploy` (the `primelogiclab-snapshots`
login in your `settings.xml`): on JDK 21 or later for `X.Y.Z-SNAPSHOT`, and on JDK 8 (or with `-Pjdk8`) for
`X.Y.Z-jdk8-SNAPSHOT`.

## License

MIT. See [LICENSE](LICENSE).
