package io.primelogiclab.tools.signingkeystool;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.PrintStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

import org.junit.Assume;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/**
 * Tests of --type ml-dsa, the post-quantum pair (FIPS 204). ML-DSA is in the JDK from Java 24, and in Java 21 from
 * update 21.0.13, so the tests that make or load an ML-DSA key are skipped on other JVMs, unless the environment
 * variable SIGNING_KEYS_REQUIRE_MLDSA is "true" (as in CI on Java 21 and 25), when they fail instead. The tests of
 * the command line run everywhere, and those of what a JVM without ML-DSA says run only there.
 */
public class MlDsaTest {

    @Rule
    public TemporaryFolder tmp = new TemporaryFolder();

    private final ByteArrayOutputStream outBytes = new ByteArrayOutputStream();
    private final ByteArrayOutputStream errBytes = new ByteArrayOutputStream();

    private int run(String... args) throws Exception {
        return SigningKeysTool.run(args, new PrintStream(outBytes, true, "UTF-8"), new PrintStream(errBytes, true, "UTF-8"));
    }

    private String out() throws Exception {
        return new String(outBytes.toByteArray(), "UTF-8");
    }

    private String err() throws Exception {
        return new String(errBytes.toByteArray(), "UTF-8");
    }

    /**
     * Checks the tool's exit code. The call to run() is the argument, so it has finished before err() is read, and a
     * wrong exit code shows what the tool printed on err.
     */
    private void assertExit(int expected, int actual) throws Exception {
        assertEquals(err(), expected, actual);
    }

    private String root() {
        return tmp.getRoot().getAbsolutePath();
    }

    private Path file(String first, String... more) {
        Path p = tmp.getRoot().toPath().resolve(first);
        for (String m : more) {
            p = p.resolve(m);
        }
        return p;
    }

    private static byte[] der(Path pem) throws Exception {
        return Pem.decode(new String(Files.readAllBytes(pem), StandardCharsets.US_ASCII));
    }

    /** Skips the test on a JVM without ML-DSA, or fails it when SIGNING_KEYS_REQUIRE_MLDSA=true. */
    private static void requireMlDsa() {
        boolean required = "true".equalsIgnoreCase(System.getenv("SIGNING_KEYS_REQUIRE_MLDSA"));
        if (required && !KeyFiles.mlDsaAvailable()) {
            fail("This Java has no ML-DSA (Java " + System.getProperty("java.version")
                    + "), and SIGNING_KEYS_REQUIRE_MLDSA is true");
        }
        Assume.assumeTrue("this Java has no ML-DSA", KeyFiles.mlDsaAvailable());
    }

    /** Makes an ML-DSA pair, then clears what that printed. */
    private void generate(String env) throws Exception {
        assertExit(0, run("generate", "--type", "ml-dsa", "--env", env, "--out", root()));
        outBytes.reset();
        errBytes.reset();
    }

    // ---- generate and check, on a Java with ML-DSA ----

    @Test
    public void generateMakesAnMlDsa65PairInTheUsualThreeFiles() throws Exception {
        requireMlDsa();
        assertExit(0, run("generate", "--type", "ml-dsa", "--env", "prod", "--out", root()));

        assertEquals("-----BEGIN PRIVATE KEY-----", Files.readAllLines(file("prod", "signing-private.pem")).get(0));
        assertEquals("-----BEGIN PUBLIC KEY-----", Files.readAllLines(file("prod", "signing-public.pem")).get(0));
        assertTrue(out(), out().contains("ML-DSA-65 (FIPS 204, post-quantum"));
        assertTrue(out(), out().contains("pair OK"));
        assertTrue(out(), out().contains("(1825 days left)"));
        assertEquals("an ML-DSA pair gets no RSA warning", "", err());

        X509Certificate certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(der(file("prod", "signing-cert.pem"))));
        assertEquals("ML-DSA-65", certificate.getSigAlgName());
        assertArrayEquals(der(file("prod", "signing-public.pem")), certificate.getPublicKey().getEncoded());
        certificate.verify(certificate.getPublicKey());
    }

    @Test
    public void levelPicksTheParameterSet() throws Exception {
        requireMlDsa();
        for (String level : new String[] {"44", "87"}) {
            assertExit(0, run("generate", "--type", "ml-dsa", "--level", level, "--env", "l" + level,
                    "--out", root()));
            assertTrue(out(), out().contains("ML-DSA-" + level + " (FIPS 204"));
            KeyFiles.Kind kind = KeyFiles.kindOf(der(file("l" + level, "signing-public.pem")));
            assertTrue(kind.mlDsa);
            assertEquals(Integer.parseInt(level), kind.size);
        }
    }

    @Test
    public void anMlDsaPairMayBeValidAfter2035() throws Exception {
        requireMlDsa();
        assertExit(0, run("generate", "--type", "ml-dsa", "--env", "prod", "--days", "3650", "--out", root()));
        assertTrue(out(), out().contains("(3650 days left)"));
        assertEquals("", err());
    }

    @Test
    public void checkTellsAnMlDsaPairFromAnRsaPairWithoutBeingTold() throws Exception {
        requireMlDsa();
        generate("pq");
        assertExit(0, run("generate", "--env", "rsa", "--days", "30", "--out", root()));
        outBytes.reset();

        assertExit(0, run("check", file("pq").toString()));
        assertTrue(out(), out().contains("public key   ML-DSA-65"));
        assertTrue(out(), out().contains("pair OK"));
        outBytes.reset();
        assertExit(0, run("check", file("rsa").toString()));
        assertTrue(out(), out().contains("public key   RSA 3072 bits"));
    }

    @Test
    public void checkWithTypeInsistsOnThatKind() throws Exception {
        requireMlDsa();
        generate("pq");
        assertExit(0, run("generate", "--env", "rsa", "--days", "30", "--out", root()));
        errBytes.reset();

        assertExit(0, run("check", file("pq").toString(), "--type", "ml-dsa"));
        assertEquals(1, run("check", file("pq").toString(), "--type", "rsa"));
        assertTrue(err(), err().contains("is an ML-DSA public key, not RSA"));
        errBytes.reset();
        assertEquals(1, run("check", file("rsa").toString(), "--type", "ml-dsa"));
        assertTrue(err(), err().contains("is an RSA public key, not ML-DSA"));
    }

    @Test
    public void checkAcceptsTheMlDsaPublicKeyAlone() throws Exception {
        requireMlDsa();
        generate("prod");
        Files.delete(file("prod", "signing-private.pem"));

        assertExit(0, run("check", file("prod").toString()));
        assertTrue(out(), out().contains("public key only"));
    }

    @Test
    public void checkFailsWhenTheMlDsaPublicKeyIsFromAnotherPair() throws Exception {
        requireMlDsa();
        generate("one");
        generate("two");
        File mixed = tmp.newFolder("mixed");
        Files.copy(file("one", "signing-private.pem"), new File(mixed, "signing-private.pem").toPath());
        Files.copy(file("two", "signing-public.pem"), new File(mixed, "signing-public.pem").toPath());

        assertEquals(1, run("check", mixed.getAbsolutePath()));
        assertTrue(err(), err().contains("not a pair"));
    }

    @Test
    public void checkPrintsTheSha256OfTheMlDsaPublicKeyBytes() throws Exception {
        requireMlDsa();
        generate("prod");
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(der(file("prod", "signing-public.pem")));

        assertEquals(0, run("check", file("prod").toString()));
        assertTrue(out(), out().contains(String.format("%064x", new BigInteger(1, digest))));
    }

    /** What an app on a Java with ML-DSA does with the files: load them by their standard encodings, sign, verify. */
    @Test
    public void anAppLoadsTheFilesWithTheJdkAndVerifiesASignature() throws Exception {
        requireMlDsa();
        generate("prod");
        KeyFactory factory = KeyFactory.getInstance("ML-DSA");
        PrivateKey privateKey = factory.generatePrivate(new PKCS8EncodedKeySpec(der(file("prod", "signing-private.pem"))));
        PublicKey publicKey = factory.generatePublic(new X509EncodedKeySpec(der(file("prod", "signing-public.pem"))));
        byte[] payload = "{\"sub\":\"acme\"}".getBytes(StandardCharsets.UTF_8);

        Signature signer = Signature.getInstance("ML-DSA");
        signer.initSign(privateKey);
        signer.update(payload);
        byte[] signature = signer.sign();

        Signature verifier = Signature.getInstance("ML-DSA");
        verifier.initVerify(publicKey);
        verifier.update(payload);
        assertTrue(verifier.verify(signature));
    }

    // ---- the command line, on any Java ----

    @Test
    public void rejectsBitsLevelsAndTypesThatDoNotFit() throws Exception {
        assertEquals(2, run("generate", "--type", "ml-dsa", "--bits", "3072", "--env", "dev", "--out", root()));
        assertTrue(err(), err().contains("--bits is for RSA"));
        for (String bad : new String[] {"50", "abc", "0"}) {
            assertEquals("level '" + bad + "'", 2,
                    run("generate", "--type", "ml-dsa", "--level", bad, "--env", "dev", "--out", root()));
        }
        assertEquals(2, run("generate", "--type", "ml-dsa", "--level", "65", "--uid", "A <a@example.com>",
                "--env", "dev", "--out", root()));
        assertEquals(2, run("generate", "--type", "openpgp", "--level", "65", "--uid", "A <a@example.com>",
                "--env", "dev", "--out", root()));
        assertEquals(2, run("generate", "--type", "dilithium", "--env", "dev", "--out", root()));
        assertFalse(Files.exists(file("dev")));
    }

    // ---- on a Java without ML-DSA ----

    @Test
    public void withoutMlDsaGenerateSaysWhichJavaItNeedsAndWritesNothing() throws Exception {
        Assume.assumeFalse("this Java has ML-DSA", KeyFiles.mlDsaAvailable());
        assertEquals(1, run("generate", "--type", "ml-dsa", "--env", "prod", "--out", root()));
        assertTrue(err(), err().contains("needs a Java with ML-DSA (FIPS 204): Java 24 or later, or Java 21 from"
                + " update 21.0.13."));
        assertTrue(err(), err().contains("This is Java " + System.getProperty("java.version")));
        assertFalse(Files.exists(file("prod")));
    }

    @Test
    public void withoutMlDsaCheckStillNamesTheKeyItFound() throws Exception {
        Assume.assumeFalse("this Java has ML-DSA", KeyFiles.mlDsaAvailable());
        Files.createDirectories(file("prod"));
        Files.write(file("prod", "signing-public.pem"),
                Pem.encode("PUBLIC KEY", minimalMlDsaSpki(0x13)).getBytes(StandardCharsets.US_ASCII));

        assertEquals(1, run("check", file("prod").toString()));
        assertTrue(err(), err().contains("the ML-DSA-87 key"));
        assertTrue(err(), err().contains("needs a Java with ML-DSA"));
    }

    // ---- telling the key kinds apart, on any Java ----

    @Test
    public void kindOfReadsTheAlgorithmOfAPublicKey() throws Exception {
        PublicKey rsa = KeyPairGenerator.getInstance("RSA").generateKeyPair().getPublic();
        KeyFiles.Kind kind = KeyFiles.kindOf(rsa.getEncoded());
        assertNotNull(kind);
        assertFalse(kind.mlDsa);

        assertEquals(44, KeyFiles.kindOf(minimalMlDsaSpki(0x11)).size);
        assertEquals(65, KeyFiles.kindOf(minimalMlDsaSpki(0x12)).size);
        assertEquals(87, KeyFiles.kindOf(minimalMlDsaSpki(0x13)).size);
        assertNull("an unknown ML-DSA-like OID", KeyFiles.kindOf(minimalMlDsaSpki(0x14)));

        PublicKey ec = KeyPairGenerator.getInstance("EC").generateKeyPair().getPublic();
        assertNull("an EC key", KeyFiles.kindOf(ec.getEncoded()));
        assertNull(KeyFiles.kindOf(new byte[0]));
        assertNull(KeyFiles.kindOf(new byte[] {0x30, (byte) 0x84}));
        assertNull(KeyFiles.kindOf("not DER at all".getBytes(StandardCharsets.US_ASCII)));
    }

    /**
     * The shortest SubjectPublicKeyInfo with an ML-DSA OID whose last byte is the given one (0x11, 0x12, 0x13 for
     * levels 44, 65, 87) and an empty key: SEQUENCE { SEQUENCE { OID }, BIT STRING }. Enough to say which key it
     * is, not to load it.
     */
    private static byte[] minimalMlDsaSpki(int lastOidByte) {
        return new byte[] {
            0x30, 0x11,
            0x30, 0x0B, 0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, (byte) lastOidByte,
            0x03, 0x02, 0x00, 0x00};
    }
}
