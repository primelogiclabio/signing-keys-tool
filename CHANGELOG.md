# Changelog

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
