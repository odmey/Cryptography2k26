package phishtrace.crypto;

import java.io.*;
import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Objects;

/**
 * Manajemen dua pasang kunci RSA-3072 (alias "enc" dan "sign") dalam KeyStore PKCS12.
 * Password selalu ditangani sebagai char[] dan dibersihkan setelah digunakan.
 */
public class KeyManagementService {
    public static final String ALIAS_ENC = "enc";
    public static final String ALIAS_SIGN = "sign";
    private static final int MIN_PASSWORD_LENGTH = 6;
    private static final int RSA_KEY_BITS = 3072;

    private final Path storeFile;
    private final PrivateKey encKey, signKey;
    private final PublicKey encPublic, signPublic;

    /** Membuka atau membuat KeyStore PKCS12. Array password diisi nol setelah dipakai. */
    public KeyManagementService(Path file, char[] password) throws Exception {
        Objects.requireNonNull(file, "Path KeyStore tidak boleh null");
        Objects.requireNonNull(password, "Password KeyStore tidak boleh null");
        this.storeFile = file.toAbsolutePath().normalize();
        Path temp = null;
        try {
            validatePassword(password);
            if (!Files.exists(storeFile)) {
                Path parent = storeFile.getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }
                temp = Files.createTempFile(parent, "phishtrace-ks-", ".tmp");
                Files.deleteIfExists(temp); // keytool harus membuat KeyStore baru dari awal
                generate(temp, ALIAS_ENC, password, 2);  // KeyStore baru: password + konfirmasi
                generate(temp, ALIAS_SIGN, password, 1);
                moveAtomicallyOrReplace(temp, storeFile);
                temp = null;
            } else if (!Files.isRegularFile(storeFile)) {
                throw new KeyStoreException("Path KeyStore bukan file reguler");
            }

            KeyStore store = loadAndValidate(storeFile, password);
            encKey = (PrivateKey) store.getKey(ALIAS_ENC, password);
            signKey = (PrivateKey) store.getKey(ALIAS_SIGN, password);
            encPublic = store.getCertificate(ALIAS_ENC).getPublicKey();
            signPublic = store.getCertificate(ALIAS_SIGN).getPublicKey();

            verifyKeyPairConsistency(ALIAS_ENC, encPublic, encKey);
            verifyKeyPairConsistency(ALIAS_SIGN, signPublic, signKey);
        } finally {
            if (temp != null) {
                try {
                    Files.deleteIfExists(temp);
                } catch (IOException ignored) {
                    // Jangan menutupi exception utama jika pembersihan temp gagal
                }
            }
            Arrays.fill(password, '\0');
        }
    }

    private static void validatePassword(char[] password) {
        if (password.length < MIN_PASSWORD_LENGTH) {
            throw new IllegalArgumentException("Password minimal " + MIN_PASSWORD_LENGTH + " karakter ASCII");
        }
        for (char c : password) {
            if (c < 32 || c >= 127) {
                throw new IllegalArgumentException("Password hanya boleh berisi karakter ASCII yang dapat dicetak");
            }
        }
    }

    private static String validateAlias(String alias) {
        if (ALIAS_ENC.equals(alias) || ALIAS_SIGN.equals(alias)) {
            return alias;
        }
        throw new IllegalArgumentException("Alias kunci tidak valid: hanya '" + ALIAS_ENC + "' dan '" + ALIAS_SIGN + "' yang diizinkan");
    }

    private static KeyStore loadAndValidate(Path file, char[] password) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(file)) {
            store.load(in, password);
        }
        if (!store.isKeyEntry(ALIAS_ENC) || !store.isKeyEntry(ALIAS_SIGN)) {
            throw new KeyStoreException("KeyStore tidak lengkap (harus memiliki alias '" + ALIAS_ENC + "' dan '" + ALIAS_SIGN + "'); pulihkan dari backup");
        }
        if (store.getCertificate(ALIAS_ENC) == null || store.getCertificate(ALIAS_SIGN) == null) {
            throw new KeyStoreException("Sertifikat untuk alias '" + ALIAS_ENC + "' atau '" + ALIAS_SIGN + "' tidak ditemukan");
        }
        return store;
    }

    private static void verifyKeyPairConsistency(String alias, PublicKey pub, PrivateKey priv)
            throws KeyStoreException {
        if (!(pub instanceof RSAPublicKey rsaPub) || !(priv instanceof RSAPrivateKey rsaPriv)) {
            throw new KeyStoreException("Kunci pada alias '" + alias + "' bukan pasangan RSA yang valid");
        }
        if (!rsaPub.getModulus().equals(rsaPriv.getModulus())) {
            throw new KeyStoreException("Public key dan private key pada alias '" + alias + "' tidak cocok");
        }
        if (rsaPub.getModulus().bitLength() < 2048) {
            throw new KeyStoreException("Ukuran kunci RSA pada alias '" + alias + "' terlalu kecil");
        }
    }

    /** Password dikirim ke keytool lewat stdin, tanpa membuat objek String. */
    private void generate(Path file, String alias, char[] password, int prompts) throws Exception {
        validateAlias(alias);
        String keytool = locateKeytool();
        ProcessBuilder pb = new ProcessBuilder(
                keytool, "-genkeypair", "-alias", alias,
                "-keyalg", "RSA", "-keysize", String.valueOf(RSA_KEY_BITS), "-validity", "365",
                "-dname", "CN=Investigator", "-storetype", "PKCS12",
                "-keystore", file.toString());
        pb.redirectErrorStream(true);
        Process p = pb.start();
        ByteBuffer bytes = StandardCharsets.US_ASCII.encode(CharBuffer.wrap(password));
        byte[] raw = bytes.array();
        try (OutputStream out = p.getOutputStream()) {
            for (int i = 0; i < prompts; i++) {
                out.write(raw, 0, bytes.limit());
                out.write('\n');
            }
            out.flush();
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
        String output = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int exit = p.waitFor();
        if (exit != 0) {
            throw new IOException("keytool gagal membuat kunci (kode " + exit + "): " + summarizeKeytoolError(output));
        }
    }

    private static String locateKeytool() throws IOException {
        Path bin = Path.of(System.getProperty("java.home"), "bin");
        Path exe = bin.resolve("keytool.exe");
        if (Files.isRegularFile(exe)) return exe.toString();
        Path plain = bin.resolve("keytool");
        if (Files.isRegularFile(plain)) return plain.toString();
        throw new IOException("Utilitas keytool tidak ditemukan di " + bin);
    }

    private static String summarizeKeytoolError(String output) {
        String trimmed = output.trim();
        if (trimmed.isEmpty()) return "tidak ada detail error";
        return trimmed.length() > 300 ? trimmed.substring(0, 300) + "..." : trimmed;
    }

    private static void moveAtomicallyOrReplace(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /** Membuat salinan backup KeyStore secara aman melalui file sementara. */
    public void backup(Path destination, boolean overwrite) throws IOException {
        Objects.requireNonNull(destination, "Path tujuan backup tidak boleh null");
        Path target = destination.toAbsolutePath().normalize();
        if (!overwrite && Files.exists(target)) {
            throw new FileAlreadyExistsException("File backup sudah ada: " + target.getFileName());
        }
        if (target.equals(storeFile)) {
            throw new IllegalArgumentException("Tujuan backup tidak boleh sama dengan file KeyStore aktif");
        }
        Path parent = target.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Path temp = Files.createTempFile(parent, "phishtrace-backup-", ".tmp");
        try {
            Files.copy(storeFile, temp, StandardCopyOption.REPLACE_EXISTING);
            moveAtomicallyOrReplace(temp, target);
            temp = null;
        } finally {
            if (temp != null) {
                try { Files.deleteIfExists(temp); } catch (IOException ignored) { }
            }
        }
    }

    /**
     * Memulihkan KeyStore dari file backup setelah memvalidasi integritas dan password.
     * Array password diisi nol setelah dipakai.
     */
    public static void restore(Path backupFile, Path targetFile, char[] password, boolean overwrite) throws Exception {
        Objects.requireNonNull(backupFile, "Path file backup tidak boleh null");
        Objects.requireNonNull(targetFile, "Path target KeyStore tidak boleh null");
        Objects.requireNonNull(password, "Password tidak boleh null");
        Path temp = null;
        try {
            validatePassword(password);
            Path source = backupFile.toAbsolutePath().normalize();
            Path target = targetFile.toAbsolutePath().normalize();
            if (!Files.isRegularFile(source)) {
                throw new NoSuchFileException("File backup tidak ditemukan: " + source.getFileName());
            }
            if (!overwrite && Files.exists(target)) {
                throw new FileAlreadyExistsException("Target KeyStore sudah ada: " + target.getFileName());
            }
            // Validasi backup terlebih dahulu sebelum menyentuh file target
            KeyStore store = loadAndValidate(source, password);
            verifyKeyPairConsistency(ALIAS_ENC, store.getCertificate(ALIAS_ENC).getPublicKey(),
                    (PrivateKey) store.getKey(ALIAS_ENC, password));
            verifyKeyPairConsistency(ALIAS_SIGN, store.getCertificate(ALIAS_SIGN).getPublicKey(),
                    (PrivateKey) store.getKey(ALIAS_SIGN, password));

            Path parent = target.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            temp = Files.createTempFile(parent, "phishtrace-restore-", ".tmp");
            Files.copy(source, temp, StandardCopyOption.REPLACE_EXISTING);
            moveAtomicallyOrReplace(temp, target);
            temp = null;
        } finally {
            if (temp != null) {
                try { Files.deleteIfExists(temp); } catch (IOException ignored) { }
            }
            Arrays.fill(password, '\0');
        }
    }

    public Path getStoreFile() { return storeFile; }

    public PublicKey publicKey(String alias) {
        return ALIAS_ENC.equals(validateAlias(alias)) ? encPublic : signPublic;
    }

    public PrivateKey privateKey(String alias) {
        return ALIAS_ENC.equals(validateAlias(alias)) ? encKey : signKey;
    }

    public String fingerprint(String alias) throws GeneralSecurityException {
        return HashService.sha256(publicKey(alias).getEncoded());
    }
}
