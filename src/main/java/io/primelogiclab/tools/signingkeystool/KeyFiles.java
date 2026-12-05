package io.primelogiclab.tools.signingkeystool;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.regex.Pattern;

/**
 * One key pair on disk: {@code <folder>/<name>-private.pem}, {@code <folder>/<name>-public.pem} and
 * {@code <folder>/<name>-cert.pem}.
 *
 * The formats are the ones Java's KeyFactory and most crypto and JWT libraries load: the private key as PKCS#8
 * ("BEGIN PRIVATE KEY", no password) and the public key as X.509 SubjectPublicKeyInfo ("BEGIN PUBLIC KEY").
 * check() reads the files back the way an app written in Java would (PKCS8EncodedKeySpec and
 * X509EncodedKeySpec), so a pair that passes here loads there.
 *
 * The key files carry no expiry, so the third file is a self-signed X.509 certificate for the same public key,
 * and its notAfter date is the pair's expiry. Apps that sign or verify do not need to read it. It is there so
 * check() can warn before the pair runs out.
 *
 * A pair is RSA (SHA256withRSA, the RS256 of JWTs) or ML-DSA (FIPS 204, post-quantum). The files are the same
 * three for both; check() tells them apart by the algorithm in the public key. ML-DSA is in the JDK from Java 24, and
 * in Java 21 from update 21.0.13. It is reached only by its name, so this class still compiles and runs on Java 8 and
 * says so when ML-DSA is missing.
 */
final class KeyFiles {

    /** The start of the file names when --name is not given. */
    static final String DEFAULT_NAME = "signing";
    /** The RSA key size when --bits is not given: 128-bit security, the level NIST asks of new keys. */
    static final int DEFAULT_BITS = 3072;
    /** The key sizes generate accepts. */
    static final int[] ALLOWED_BITS = {2048, 3072, 4096};
    /** How long a pair is valid when --days is not given: 5 years. */
    static final int DEFAULT_DAYS = 1825;
    /** The longest validity generate accepts: 10 years. */
    static final int MAX_DAYS = 3650;
    /** check() reports an expiry this close, or closer, as a warning. */
    static final int WARN_DAYS = 30;
    /** The ML-DSA levels generate accepts (FIPS 204 parameter sets ML-DSA-44, -65 and -87). */
    static final int[] ML_DSA_LEVELS = {44, 65, 87};
    /** The ML-DSA level when --level is not given: NIST security category 3. */
    static final int DEFAULT_ML_DSA_LEVEL = 65;
    /**
     * NIST IR 8547 deprecates RSA signatures after 2030: from this moment on, an RSA key is deprecated. generate
     * warns about an RSA key that is still valid then, and check warns about every RSA key once it has come.
     */
    static final Instant RSA_DEPRECATED_FROM = Instant.parse("2031-01-01T00:00:00Z");
    /** NIST IR 8547 disallows RSA signatures after 2035: generate refuses an RSA key that would still be valid then. */
    static final Instant RSA_DISALLOWED_FROM = Instant.parse("2036-01-01T00:00:00Z");

    /** The DER of the rsaEncryption OID (1.2.840.113549.1.1.1), as it starts a public key's algorithm. */
    private static final byte[] RSA_OID = {
        0x06, 0x09, 0x2A, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x01, 0x01};
    /** The DER of the ML-DSA OIDs (2.16.840.1.101.3.4.3.17, .18, .19) without the last byte, which is the level. */
    private static final byte[] ML_DSA_OID_PREFIX = {
        0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03};

    /** The kind of pair: RSA of a size in bits, or ML-DSA at a level. */
    static final class Kind {
        /** True for ML-DSA, false for RSA. */
        final boolean mlDsa;
        /** The RSA size in bits, or the ML-DSA level (44, 65 or 87). */
        final int size;

        private Kind(boolean mlDsa, int size) {
            this.mlDsa = mlDsa;
            this.size = size;
        }

        static Kind rsa(int bits) {
            return new Kind(false, bits);
        }

        static Kind mlDsa(int level) {
            return new Kind(true, level);
        }

        /** The name keytool takes for -keyalg: RSA, or ML-DSA-44, ML-DSA-65 or ML-DSA-87. */
        String keytoolAlgorithm() {
            return mlDsa ? "ML-DSA-" + size : "RSA";
        }

        /** The name the command line uses for --type: rsa or ml-dsa. */
        String typeName() {
            return mlDsa ? "ml-dsa" : "rsa";
        }

        /** What the command line prints on its "key" line. */
        String describe() {
            return mlDsa
                    ? "ML-DSA-" + size + " (FIPS 204, post-quantum; JWT alg ML-DSA-" + size + ")"
                    : "RSA " + size + " bits (SHA256withRSA / RS256)";
        }
    }

    /** Used to round the time left up to whole days. */
    private static final long MILLIS_PER_DAY = 24L * 60 * 60 * 1000;

    /** Environment, client and name become file and folder names, so they get a short, safe alphabet. */
    private static final Pattern SAFE_NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");

    /** What check() signs with the private key and verifies with the public key to prove they belong together. */
    private static final byte[] TEST_MESSAGE = "signing-keys check".getBytes(StandardCharsets.UTF_8);

    /** What check() found, for the command line to print. */
    static final class Report {
        /** The kind of pair, with the size of an RSA key in bits. */
        final Kind kind;
        /** The public key's fingerprint. See {@link KeyFiles#fingerprint(PublicKey)}. */
        final String fingerprint;
        /** True when the private key was present and signed what the public key verified. */
        final boolean pairChecked;
        /** When the certificate runs out, or null when there is no certificate file (a pair made by another tool, for example). */
        final Instant notAfter;
        /** Whole days left until notAfter, rounded up. Only meaningful when notAfter is not null. */
        final long daysLeft;

        Report(Kind kind, String fingerprint, boolean pairChecked, Instant notAfter, long daysLeft) {
            this.kind = kind;
            this.fingerprint = fingerprint;
            this.pairChecked = pairChecked;
            this.notAfter = notAfter;
            this.daysLeft = daysLeft;
        }

        /** True when the pair has an expiry and it is {@link KeyFiles#WARN_DAYS} days away or closer. */
        boolean expiresSoon() {
            return notAfter != null && daysLeft <= WARN_DAYS;
        }
    }

    private final Path folder;
    private final String name;
    /** Where warnings go, such as a private key file that could not be limited to its owner. */
    private final PrintStream err;
    /** What "now" is when check() decides whether the certificate has expired. */
    private final Clock clock;

    /** The pair called name in folder. Nothing is read or written until generate() or check() is called. */
    KeyFiles(Path folder, String name, PrintStream err, Clock clock) {
        this.folder = folder;
        this.name = name;
        this.err = err;
        this.clock = clock;
    }

    /** {@code <folder>/<name>-private.pem}: for the one app that signs. */
    Path privateFile() {
        return folder.resolve(name + "-private.pem");
    }

    /** {@code <folder>/<name>-public.pem}: for every app that verifies. */
    Path publicFile() {
        return folder.resolve(name + "-public.pem");
    }

    /** {@code <folder>/<name>-cert.pem}: the self-signed certificate that holds the expiry. */
    Path certFile() {
        return folder.resolve(name + "-cert.pem");
    }

    /**
     * Refuses a value that is not safe as a file or folder name, such as one with a slash or "..". The option is
     * named in the message, so the user knows which one to fix.
     */
    static void requireSafeName(String option, String value) throws UsageException {
        if (value == null || !SAFE_NAME.matcher(value).matches()) {
            throw new UsageException(option + " '" + value + "' is not allowed. Use letters, digits, '.', '_' and '-' only,"
                    + " start with a letter or digit, and keep it to 64 characters.");
        }
    }

    /** True when generate accepts this key size. See {@link #ALLOWED_BITS}. */
    static boolean isAllowedBits(int bits) {
        for (int allowed : ALLOWED_BITS) {
            if (allowed == bits) {
                return true;
            }
        }
        return false;
    }

    /** True when generate accepts this ML-DSA level. See {@link #ML_DSA_LEVELS}. */
    static boolean isAllowedLevel(int level) {
        for (int allowed : ML_DSA_LEVELS) {
            if (allowed == level) {
                return true;
            }
        }
        return false;
    }

    /**
     * The most days an RSA key made now can be valid and still expire before {@link #RSA_DISALLOWED_FROM}, or 0
     * when there are none left.
     */
    static int maxRsaDays(Instant now) {
        if (!now.isBefore(RSA_DISALLOWED_FROM)) {
            return 0;
        }
        long millis = Duration.between(now, RSA_DISALLOWED_FROM).toMillis();
        return (int) Math.min(MAX_DAYS, (millis - 1) / MILLIS_PER_DAY);
    }

    /**
     * The most days an RSA key made now can be valid and still expire before {@link #RSA_DEPRECATED_FROM}, or 0
     * when there are none left. The warning about an RSA key that outlives 2030 suggests this as --days.
     */
    static int daysToRsaDeprecation(Instant now) {
        if (!now.isBefore(RSA_DEPRECATED_FROM)) {
            return 0;
        }
        return (int) ((Duration.between(now, RSA_DEPRECATED_FROM).toMillis() - 1) / MILLIS_PER_DAY);
    }

    /**
     * True when this JVM has ML-DSA: Java 24 or later, or Java 21 from update 21.0.13. It is looked up by name, so
     * other JVMs just say no.
     */
    static boolean mlDsaAvailable() {
        try {
            KeyPairGenerator.getInstance("ML-DSA-65");
            Signature.getInstance("ML-DSA");
            KeyFactory.getInstance("ML-DSA");
            return true;
        } catch (NoSuchAlgorithmException e) {
            return false;
        }
    }

    /** Fails with the Java version when this JVM has no ML-DSA. what names the key, for the message. */
    static void requireMlDsa(String what) throws FailException {
        if (!mlDsaAvailable()) {
            throw new FailException(what + " needs a Java with ML-DSA (FIPS 204): Java 24 or later, or Java 21 from"
                    + " update 21.0.13. This is Java " + System.getProperty("java.version")
                    + " (" + System.getProperty("java.home") + ").");
        }
    }

    /** True when generate accepts this many days of validity: 1 to {@link #MAX_DAYS}. */
    static boolean isAllowedDays(int days) {
        return days >= 1 && days <= MAX_DAYS;
    }

    /** The UTC date of an instant, as yyyy-MM-dd. */
    static String date(Instant instant) {
        return instant.toString().substring(0, 10);
    }

    /**
     * Creates a new pair and a certificate that expires after the given number of days, writes the three files,
     * then reads them back with check(), so a pair is never reported that could not be loaded. The subject is
     * the certificate's common name. Unless force is true, nothing is touched when any of the three files
     * already exists, because replacing a pair breaks everything signed with the old one.
     */
    Report generate(Kind kind, int days, String subject, boolean force) throws FailException {
        if (kind.mlDsa) {
            requireMlDsa("An ML-DSA pair");
        }
        if (!force) {
            for (Path file : new Path[] {privateFile(), publicFile(), certFile()}) {
                if (Files.exists(file)) {
                    throw new FailException(file + " already exists. Use --force to replace it. "
                            + "Anything signed with the old pair stops verifying once the new public key is in place.");
                }
            }
        }
        // Made before anything is written, so a keytool failure leaves the folder as it was.
        Keytool.Result made = Keytool.generate(kind, days, subject, err);
        try {
            Files.createDirectories(folder);
            // getEncoded() gives PKCS#8 for the private key and X.509 for the public key.
            writePrivate(Pem.encode("PRIVATE KEY", made.privateKey.getEncoded()));
            write(publicFile(), Pem.encode("PUBLIC KEY", made.certificate.getPublicKey().getEncoded()));
            write(certFile(), Pem.encode("CERTIFICATE", made.certificate.getEncoded()));
        } catch (IOException | GeneralSecurityException e) {
            throw new FailException("Could not write the key pair in " + folder + ": " + e, e);
        }
        return check(kind.typeName());
    }

    /**
     * Reads the files back the way an app that signs or verifies would. The public key file must be there, RSA
     * or ML-DSA; when type is rsa or ml-dsa it must be that one. The private key file is optional, because an
     * app that only verifies signatures holds the public key alone. When both are there, signs a test string with
     * the private key and checks it with the public key. The certificate file is optional too, because pairs made
     * by other tools have none. When it is there it must be for the public key, and it must not have expired.
     */
    Report check(String type) throws FailException {
        Path publicFile = publicFile();
        Path privateFile = privateFile();
        if (!Files.exists(publicFile)) {
            throw new FailException("Missing " + publicFile + ". The public key file must be there.");
        }
        byte[] publicDer = readPem(publicFile);
        Kind found = kindOf(publicDer);
        if (found == null) {
            throw new FailException(publicFile + " is neither an RSA nor an ML-DSA public key.");
        }
        if (type != null && !type.equals(found.typeName())) {
            throw new FailException(publicFile + " is " + (found.mlDsa ? "an ML-DSA" : "an RSA")
                    + " public key, not " + ("ml-dsa".equals(type) ? "ML-DSA" : "RSA") + ".");
        }
        if (found.mlDsa) {
            requireMlDsa("Checking the ML-DSA-" + found.size + " key in " + publicFile);
        }
        String algorithm = found.mlDsa ? "ML-DSA" : "RSA";
        PublicKey publicKey = readPublic(publicFile, publicDer, algorithm);
        Kind kind = found.mlDsa ? found : Kind.rsa(((RSAPublicKey) publicKey).getModulus().bitLength());
        boolean pairChecked = false;
        if (Files.exists(privateFile)) {
            PrivateKey privateKey = readPrivate(privateFile, algorithm);
            verifyPair(privateKey, publicKey, found.mlDsa ? "ML-DSA" : "SHA256withRSA");
            pairChecked = true;
        }
        Instant notAfter = null;
        long daysLeft = 0;
        Path certFile = certFile();
        if (Files.exists(certFile)) {
            X509Certificate certificate = readCertificate(certFile);
            if (!Arrays.equals(certificate.getPublicKey().getEncoded(), publicKey.getEncoded())) {
                throw new FailException(certFile + " is for a different public key than " + publicFile + ".");
            }
            notAfter = certificate.getNotAfter().toInstant();
            Instant now = clock.instant();
            if (now.isAfter(notAfter)) {
                throw new FailException("The key expired on " + date(notAfter) + " (" + certFile
                        + "). Generate a new pair.");
            }
            // Rounded up, so a key with any part of a day left never reports 0 days.
            long millisLeft = Duration.between(now, notAfter).toMillis();
            daysLeft = (millisLeft + MILLIS_PER_DAY - 1) / MILLIS_PER_DAY;
        }
        return new Report(kind, fingerprint(publicKey), pairChecked, notAfter, daysLeft);
    }

    /**
     * The kind of key in an X.509 SubjectPublicKeyInfo, from the OID of its algorithm: RSA (size not yet known, 0)
     * or ML-DSA at its level. Null for anything else, or bytes that are not a SubjectPublicKeyInfo. Reading the
     * OID needs no ML-DSA support, so an older JVM can still say which key a file holds.
     */
    static Kind kindOf(byte[] spki) {
        // SEQUENCE { SEQUENCE { OID, ... }, BIT STRING }: step into both sequences to the OID.
        int pos = contentStart(spki, 0, 0x30);
        pos = pos < 0 ? -1 : contentStart(spki, pos, 0x30);
        if (pos < 0) {
            return null;
        }
        if (startsWith(spki, pos, RSA_OID)) {
            return Kind.rsa(0);
        }
        if (startsWith(spki, pos, ML_DSA_OID_PREFIX) && pos + ML_DSA_OID_PREFIX.length < spki.length) {
            switch (spki[pos + ML_DSA_OID_PREFIX.length]) {
                case 0x11:
                    return Kind.mlDsa(44);
                case 0x12:
                    return Kind.mlDsa(65);
                case 0x13:
                    return Kind.mlDsa(87);
                default:
                    return null;
            }
        }
        return null;
    }

    /** Where the content of the DER element with the given tag at pos starts, or -1 when it is not there. */
    private static int contentStart(byte[] der, int pos, int tag) {
        if (pos + 2 > der.length || (der[pos] & 0xFF) != tag) {
            return -1;
        }
        int first = der[pos + 1] & 0xFF;
        if (first < 0x80) {
            return pos + 2;
        }
        int lengthBytes = first & 0x7F;
        int start = pos + 2 + lengthBytes;
        return lengthBytes == 0 || lengthBytes > 4 || start > der.length ? -1 : start;
    }

    private static boolean startsWith(byte[] bytes, int pos, byte[] prefix) {
        if (pos + prefix.length > bytes.length) {
            return false;
        }
        for (int i = 0; i < prefix.length; i++) {
            if (bytes[pos + i] != prefix[i]) {
                return false;
            }
        }
        return true;
    }

    /**
     * SHA-256 of the public key's DER bytes (the X.509 SubjectPublicKeyInfo inside the PEM), as 64 lowercase hex
     * characters. Compare two copies of a public key by comparing this. It matches
     * {@code openssl pkey -pubin -in <file> -outform DER | openssl dgst -sha256}, for RSA and ML-DSA alike.
     */
    static String fingerprint(PublicKey publicKey) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(publicKey.getEncoded());
            return String.format("%064x", new BigInteger(1, digest));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 is missing from this JVM", e);
        }
    }

    /** Loads an X.509 SubjectPublicKeyInfo public key (RSA or ML-DSA), the way an app that verifies would. */
    private PublicKey readPublic(Path file, byte[] der, String algorithm) throws FailException {
        try {
            return KeyFactory.getInstance(algorithm).generatePublic(new X509EncodedKeySpec(der));
        } catch (GeneralSecurityException e) {
            throw new FailException("Cannot read " + file + " as an X.509 public key (it must start with"
                    + " -----BEGIN PUBLIC KEY-----): " + e, e);
        }
    }

    /**
     * Loads a PKCS#8 private key, the way an app that signs would. An older PKCS#1 key does not load; the error
     * then says so and gives the OpenSSL command that converts it.
     */
    private PrivateKey readPrivate(Path file, String algorithm) throws FailException {
        try {
            return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(readPem(file)));
        } catch (GeneralSecurityException e) {
            String hint = firstLine(file).contains("RSA PRIVATE KEY")
                    ? " It looks like a PKCS#1 key. Convert it: openssl pkcs8 -topk8 -inform PEM -outform PEM -nocrypt"
                            + " -in <old file> -out <new file>"
                    : "";
            throw new FailException("Cannot read " + file + " as a PKCS#8 " + algorithm + " private key (it must start"
                    + " with -----BEGIN PRIVATE KEY----- and have no password)." + hint, e);
        }
    }

    /** Loads the X.509 certificate that holds the expiry. */
    private X509Certificate readCertificate(Path file) throws FailException {
        try {
            return (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(readPem(file)));
        } catch (GeneralSecurityException e) {
            throw new FailException("Cannot read " + file + " as an X.509 certificate (it must start with"
                    + " -----BEGIN CERTIFICATE-----): " + e, e);
        }
    }

    /** The DER bytes of a PEM file. A file that cannot be read, or is not PEM, fails with the file named. */
    private static byte[] readPem(Path file) throws FailException {
        try {
            return Pem.decode(new String(Files.readAllBytes(file), StandardCharsets.US_ASCII));
        } catch (IOException e) {
            throw new FailException("Cannot read " + file + ": " + e, e);
        } catch (IllegalArgumentException e) {
            throw new FailException(file + " is not valid PEM text: " + e.getMessage(), e);
        }
    }

    /** The first line of a file, or "" when it cannot be read. Only used to recognize a PKCS#1 key for the hint. */
    private static String firstLine(Path file) {
        try {
            String text = new String(Files.readAllBytes(file), StandardCharsets.US_ASCII);
            int end = text.indexOf('\n');
            return end < 0 ? text : text.substring(0, end);
        } catch (IOException e) {
            return "";
        }
    }

    /**
     * Signs the test message with the private key and verifies it with the public key, using the signature
     * algorithm an app would (SHA256withRSA or ML-DSA). Fails when the two keys are not a pair.
     */
    private static void verifyPair(PrivateKey privateKey, PublicKey publicKey, String algorithm) throws FailException {
        try {
            Signature signer = Signature.getInstance(algorithm);
            signer.initSign(privateKey);
            signer.update(TEST_MESSAGE);
            byte[] signature = signer.sign();

            Signature checker = Signature.getInstance(algorithm);
            checker.initVerify(publicKey);
            checker.update(TEST_MESSAGE);
            if (!checker.verify(signature)) {
                throw new FailException("The public key does not match the private key. They are not a pair.");
            }
        } catch (GeneralSecurityException e) {
            throw new FailException("Could not sign and verify a test string: " + e, e);
        }
    }

    /** Writes a file that may be shared: the public key or the certificate. */
    private void write(Path file, String pem) throws IOException {
        Files.write(file, pem.getBytes(StandardCharsets.US_ASCII));
    }

    /** Writes the private key file so it is never readable by others. See {@link #writeOwnerOnly}. */
    private void writePrivate(String pem) throws IOException {
        writeOwnerOnly(privateFile(), pem, err);
    }

    /**
     * Creates a file, limits it to its owner, then writes the text, so a secret is never readable by others, not
     * even for a moment. Problems limiting the file are warnings on err.
     */
    static void writeOwnerOnly(Path file, String text, PrintStream err) throws IOException {
        if (!Files.exists(file)) {
            Files.createFile(file);
        }
        restrictToOwner(file, err);
        Files.write(file, text.getBytes(StandardCharsets.US_ASCII),
                StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING);
    }

    /**
     * Limits a file to its owner: rw------- on a POSIX file system, or on Windows an access list with a single
     * entry, for the owner. When neither is possible it warns instead of failing, because the pair itself is
     * fine and the user can protect the file another way.
     */
    private static void restrictToOwner(Path file, PrintStream err) {
        try {
            PosixFileAttributeView posix = Files.getFileAttributeView(file, PosixFileAttributeView.class);
            if (posix != null) {
                posix.setPermissions(PosixFilePermissions.fromString("rw-------"));
                return;
            }
            AclFileAttributeView acl = Files.getFileAttributeView(file, AclFileAttributeView.class);
            if (acl != null) {
                UserPrincipal owner = Files.getOwner(file);
                AclEntry entry = AclEntry.newBuilder()
                        .setType(AclEntryType.ALLOW)
                        .setPrincipal(owner)
                        .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                        .build();
                acl.setAcl(Collections.singletonList(entry));
                return;
            }
            err.println("warning: this file system cannot limit " + file + " to its owner. Protect it yourself.");
        } catch (IOException | UnsupportedOperationException e) {
            err.println("warning: could not limit " + file + " to its owner (" + e + "). Protect it yourself.");
        }
    }
}
