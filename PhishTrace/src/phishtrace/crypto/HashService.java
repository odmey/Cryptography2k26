package phishtrace.crypto;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Objects;

/** Layanan hashing SHA-256 untuk array byte maupun file berukuran besar (streaming). */
public class HashService {
    private static final int BUFFER_SIZE = 8192;

    public static String sha256(byte[] data) throws GeneralSecurityException {
        Objects.requireNonNull(data, "Data untuk hashing tidak boleh null");
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return HexFormat.of().formatHex(digest.digest(data));
    }

    /** Menghitung SHA-256 file secara streaming tanpa mengubah file asli. */
    public static String sha256(Path file) throws IOException, GeneralSecurityException {
        Objects.requireNonNull(file, "Path file tidak boleh null");
        if (!Files.isRegularFile(file)) {
            throw new IOException("File tidak ditemukan atau bukan file reguler: " + file.getFileName());
        }
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] buffer = new byte[BUFFER_SIZE];
        try (InputStream in = Files.newInputStream(file)) {
            int read;
            while ((read = in.read(buffer)) != -1) {
                digest.update(buffer, 0, read);
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }
}
