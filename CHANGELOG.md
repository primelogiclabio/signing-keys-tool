# Changelog

## 1.2.0 (unreleased)

Post-quantum signing and the NIST deadlines for RSA ([NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final):
RSA signatures deprecated after 2030, disallowed after 2035).

- `generate --type ml-dsa` makes an ML-DSA pair (FIPS 204), with `--level 44`, `65` (the default) or `87`. The
  certificate is signed with ML-DSA at the same level. ML-DSA needs Java 24 or later, or Java 21 from update
  21.0.13; on any other Java it fails with a clear message and writes nothing.
- `check` tells an RSA pair from an ML-DSA pair by itself; `--type rsa` or `--type ml-dsa` makes it insist on one.
- The default RSA key size is now **3072 bits** (was 2048). `--bits 2048` still works.
- `generate` warns when an RSA pair is still valid after 2030, and gives the `--days` that ends it in 2030.
- `generate` refuses an RSA pair that would still be valid after 2035 (exit code 2). Without `--days`, it shortens
  the pair to end in 2035 instead.
- `check` warns about every RSA pair from 2031 on (exit code still 0).
- Two jars, built from the same code:
  - `X.Y.Z` for Java 21 and later
  - `X.Y.Z-jdk8` for Java 8 to 20
- The version in `pom.xml` is `${revision}${changelist}`, and the flatten plugin writes the real version into the
  published pom.

## 1.1.0 (2026-11-29)

No changes to the tool: the code is the same as 1.0.0. The first release made from the snapshot line (1.1.0-SNAPSHOT
on `https://repo.primelogiclab.io/snapshots`).

## 1.0.0 (2026-11-29)

The first release, on `https://repo.primelogiclab.io/releases` as `io.primelogiclab.tools:signing-keys-tool:1.0.0`:
the jar, a sources jar and a javadoc jar, each signed.

- `generate` and `check` for RSA key pairs (PEM files) for SHA256withRSA, one pair per environment or client, with a
  self-signed certificate that records the expiry.
- `generate --type openpgp` and `check --type openpgp` for the OpenPGP key that signs Maven Central releases.
- Runs on Java 8 and later, with no dependencies. Needs the JDK's `keytool` for `generate`.

### Known limitations

- The expiry is advisory: apps that load only the two PEM files keep accepting an expired key. Only `check` looks at
  the date.
- No key rollover: the tool has no key IDs and doesn't publish a key set.
- macOS isn't tested; CI runs on Windows and Linux.
