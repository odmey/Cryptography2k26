package phishtrace.service;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.*;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import phishtrace.crypto.*;

/** Paket bukti: evidence.enc, report.txt, manifest.properties, manifest.sig */
public class EvidenceService {
    private static final String FILE_EVIDENCE = "evidence.enc";
    private static final String FILE_REPORT = "report.txt";
    private static final String FILE_MANIFEST = "manifest.properties";
    private static final String FILE_SIG = "manifest.sig";

    private static final Set<String> ALLOWED_FILES = Set.of(FILE_EVIDENCE, FILE_REPORT, FILE_MANIFEST, FILE_SIG);
    private static final Set<String> REQUIRED_MANIFEST_KEYS = Set.of(
            "version", "caseId", "encKeyId", "signKeyId", "created",
            "evidenceSha256", "reportSha256", "nonce", "wrappedKey");
    private static final Pattern CASE_ID_PATTERN = Pattern.compile(
            "^CASE-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");
    private static final Pattern SHA256_HEX = Pattern.compile("^[0-9a-f]{64}$");
    private static final String MANIFEST_VERSION = "2";

    private final KeyManagementService keys;

    public EvidenceService(KeyManagementService keys) {
        this.keys = Objects.requireNonNull(keys, "KeyManagementService tidak boleh null");
    }

    public Path secure(byte[] original, String sourceName, Path root) throws Exception {
        Objects.requireNonNull(original, "Data email asli tidak boleh null");
        Objects.requireNonNull(root, "Direktori root bukti tidak boleh null");
        if (original.length == 0) {
            throw new IllegalArgumentException("Data email kosong tidak dapat diamankan");
        }
        String safeSource = sanitizeSourceName(sourceName);
        String id = "CASE-" + UUID.randomUUID();
        Path normalizedRoot = root.toAbsolutePath().normalize();
        Files.createDirectories(normalizedRoot);
        Path finalDir = resolveSafeChild(normalizedRoot, id);
        if (Files.exists(finalDir)) {
            throw new FileAlreadyExistsException("Direktori kasus sudah ada: " + id);
        }

        Path tempDir = Files.createTempDirectory(normalizedRoot, ".tmp-" + id + "-");
        boolean committed = false;
        try {
            Instant created = Instant.now();
            String encKeyId = keys.fingerprint(KeyManagementService.ALIAS_ENC);
            String signKeyId = keys.fingerprint(KeyManagementService.ALIAS_SIGN);
            String evidenceHash = HashService.sha256(original);

            SecretKey aes = EncryptionService.newAesKey();
            byte[] nonce = EncryptionService.newNonce();
            byte[] aad = id.getBytes(StandardCharsets.UTF_8);
            byte[] ciphertext = EncryptionService.aesGcm(Cipher.ENCRYPT_MODE, aes, nonce, aad, original);

            byte[] report = ("Kasus: " + id
                    + "\nWaktu: " + created
                    + "\nFile sumber: " + safeSource
                    + "\nSHA-256: " + evidenceHash
                    + "\nKunci enkripsi: " + encKeyId
                    + "\nKunci tanda tangan: " + signKeyId
                    + "\nKriptografi: SHA-256, AES-256-GCM, RSA-3072 OAEP, RSA-3072 PSS\n\n"
                    + PhishingAnalyzer.analyze(EmailParser.parse(original)))
                    .getBytes(StandardCharsets.UTF_8);
            String reportHash = HashService.sha256(report);

            byte[] wrappedKey = EncryptionService.wrap(aes, keys.publicKey(KeyManagementService.ALIAS_ENC));
            Base64.Encoder b64 = Base64.getEncoder();
            String manifest = "version=" + MANIFEST_VERSION
                    + "\ncaseId=" + id
                    + "\nencKeyId=" + encKeyId
                    + "\nsignKeyId=" + signKeyId
                    + "\ncreated=" + created
                    + "\nevidenceSha256=" + evidenceHash
                    + "\nreportSha256=" + reportHash
                    + "\nnonce=" + b64.encodeToString(nonce).replace("=", "\\=")
                    + "\nwrappedKey=" + b64.encodeToString(wrappedKey).replace("=", "\\=") + "\n";
            byte[] manifestBytes = manifest.getBytes(StandardCharsets.UTF_8);
            byte[] signature = SignatureService.sign(manifestBytes, keys.privateKey(KeyManagementService.ALIAS_SIGN));

            Files.write(tempDir.resolve(FILE_EVIDENCE), ciphertext, StandardOpenOption.CREATE_NEW);
            Files.write(tempDir.resolve(FILE_REPORT), report, StandardOpenOption.CREATE_NEW);
            Files.write(tempDir.resolve(FILE_MANIFEST), manifestBytes, StandardOpenOption.CREATE_NEW);
            Files.write(tempDir.resolve(FILE_SIG), signature, StandardOpenOption.CREATE_NEW);

            try {
                Files.move(tempDir, finalDir, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tempDir, finalDir);
            }
            committed = true;
            return finalDir;
        } finally {
            if (!committed) {
                deleteDirectoryQuietly(tempDir);
            }
        }
    }

    /** Mengembalikan email asli hanya jika semua pemeriksaan integritas dan kriptografi lolos. */
    public byte[] verify(Path dir) throws Exception {
        Objects.requireNonNull(dir, "Direktori paket bukti tidak boleh null");
        Path normalizedDir = dir.toAbsolutePath().normalize();
        if (!Files.isDirectory(normalizedDir) || Files.isSymbolicLink(normalizedDir)) {
            throw new GeneralSecurityException("Direktori paket bukti tidak valid atau berupa symbolic link");
        }

        validatePackageStructure(normalizedDir);

        byte[] manifestBytes = Files.readAllBytes(normalizedDir.resolve(FILE_MANIFEST));
        byte[] sigBytes = Files.readAllBytes(normalizedDir.resolve(FILE_SIG));
        if (!SignatureService.verify(manifestBytes, sigBytes, keys.publicKey(KeyManagementService.ALIAS_SIGN))) {
            throw new GeneralSecurityException("Tanda tangan manifest TIDAK VALID");
        }

        Map<String, String> manifest = parseStrictManifest(manifestBytes);
        String version = manifest.get("version");
        String caseId = manifest.get("caseId");
        String encKeyId = manifest.get("encKeyId");
        String signKeyId = manifest.get("signKeyId");
        String created = manifest.get("created");
        String evidenceSha256 = manifest.get("evidenceSha256");
        String reportSha256 = manifest.get("reportSha256");

        if (!MANIFEST_VERSION.equals(version)) {
            throw new GeneralSecurityException("Versi paket bukti tidak didukung: " + version);
        }
        if (!keys.fingerprint(KeyManagementService.ALIAS_ENC).equals(encKeyId)
                || !keys.fingerprint(KeyManagementService.ALIAS_SIGN).equals(signKeyId)) {
            throw new GeneralSecurityException("Identitas kunci tidak cocok dengan KeyStore saat ini");
        }
        if (!CASE_ID_PATTERN.matcher(caseId).matches()) {
            throw new GeneralSecurityException("Format caseId tidak valid");
        }
        if (!normalizedDir.getFileName().toString().equals(caseId)) {
            throw new GeneralSecurityException("Manifest bukan milik folder kasus ini");
        }
        if (!SHA256_HEX.matcher(evidenceSha256).matches() || !SHA256_HEX.matcher(reportSha256).matches()) {
            throw new GeneralSecurityException("Format hash SHA-256 pada manifest tidak valid");
        }
        try {
            Instant.parse(created);
        } catch (DateTimeParseException e) {
            throw new GeneralSecurityException("Format timestamp created pada manifest tidak valid");
        }

        String actualReportHash = HashService.sha256(normalizedDir.resolve(FILE_REPORT));
        if (!actualReportHash.equals(reportSha256)) {
            throw new GeneralSecurityException("Laporan investigasi telah DIUBAH");
        }

        Base64.Decoder b64 = Base64.getDecoder();
        byte[] nonce;
        byte[] wrappedKey;
        try {
            nonce = b64.decode(manifest.get("nonce"));
            wrappedKey = b64.decode(manifest.get("wrappedKey"));
        } catch (IllegalArgumentException e) {
            throw new GeneralSecurityException("Encoding Base64 nonce atau wrappedKey tidak valid");
        }
        if (nonce.length != EncryptionService.GCM_NONCE_BYTES) {
            throw new GeneralSecurityException("Panjang nonce tidak valid (harus 12 byte)");
        }
        if (wrappedKey.length == 0) {
            throw new GeneralSecurityException("wrappedKey kosong atau rusak");
        }

        SecretKey aes = EncryptionService.unwrap(wrappedKey, keys.privateKey(KeyManagementService.ALIAS_ENC));
        byte[] ciphertext = Files.readAllBytes(normalizedDir.resolve(FILE_EVIDENCE));
        byte[] plain = EncryptionService.aesGcm(
                Cipher.DECRYPT_MODE, aes, nonce, caseId.getBytes(StandardCharsets.UTF_8), ciphertext);

        if (!HashService.sha256(plain).equals(evidenceSha256)) {
            throw new GeneralSecurityException("Fingerprint bukti hasil dekripsi TIDAK COCOK");
        }
        return plain;
    }

    private static void validatePackageStructure(Path dir) throws IOException, GeneralSecurityException {
        Set<String> found = new LinkedHashSet<>();
        try (Stream<Path> entries = Files.list(dir)) {
            for (Path entry : entries.toList()) {
                String name = entry.getFileName().toString();
                if (!ALLOWED_FILES.contains(name)) {
                    throw new GeneralSecurityException("Ditemukan file/folder tidak diizinkan dalam paket bukti: " + name);
                }
                if (Files.isSymbolicLink(entry) || !Files.isRegularFile(entry)) {
                    throw new GeneralSecurityException("Entry paket bukti bukan file reguler yang aman: " + name);
                }
                found.add(name);
            }
        }
        for (String required : ALLOWED_FILES) {
            if (!found.contains(required)) {
                throw new GeneralSecurityException("File paket bukti tidak lengkap, hilang: " + required);
            }
        }
    }

    private static Map<String, String> parseStrictManifest(byte[] manifestBytes) throws GeneralSecurityException {
        String content = new String(manifestBytes, StandardCharsets.UTF_8);
        Map<String, String> map = new LinkedHashMap<>();
        String[] lines = content.replace("\r\n", "\n").split("\n");
        for (String rawLine : lines) {
            if (rawLine.isEmpty()) continue;
            int eq = rawLine.indexOf('=');
            if (eq <= 0) {
                throw new GeneralSecurityException("Format baris manifest rusak");
            }
            String key = rawLine.substring(0, eq).trim();
            if (!REQUIRED_MANIFEST_KEYS.contains(key)) {
                throw new GeneralSecurityException("Field manifest tidak dikenal: " + key);
            }
            if (map.containsKey(key)) {
                throw new GeneralSecurityException("Field manifest duplikat: " + key);
            }
            String value = rawLine.substring(eq + 1).replace("\\=", "=");
            if (value.isEmpty()) {
                throw new GeneralSecurityException("Field manifest kosong: " + key);
            }
            map.put(key, value);
        }
        if (!map.keySet().equals(REQUIRED_MANIFEST_KEYS)) {
            throw new GeneralSecurityException("Manifest tidak lengkap");
        }
        return map;
    }

    private static String sanitizeSourceName(String name) {
        if (name == null || name.isBlank()) return "unknown.eml";
        String stripped = name.replace('\\', '/');
        int slash = stripped.lastIndexOf('/');
        if (slash >= 0) stripped = stripped.substring(slash + 1);
        stripped = stripped.replaceAll("[\\p{Cntrl}]", "_").trim();
        if (stripped.isEmpty() || stripped.equals(".") || stripped.equals("..")) return "unknown.eml";
        return stripped.length() > 150 ? stripped.substring(0, 150) : stripped;
    }

    private static Path resolveSafeChild(Path parent, String childName) throws GeneralSecurityException {
        Path resolved = parent.resolve(childName).normalize();
        if (!resolved.startsWith(parent) || resolved.equals(parent)) {
            throw new GeneralSecurityException("Path tidak aman terdeteksi");
        }
        return resolved;
    }

    private static void deleteDirectoryQuietly(Path dir) {
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(path -> {
                try { Files.deleteIfExists(path); } catch (IOException ignored) { }
            });
        } catch (IOException ignored) {
            // Abaikan kegagalan pembersihan agar error utama tetap terlihat
        }
    }
}
