import java.nio.file.*;
import java.security.*;
import java.util.*;
import javax.crypto.Cipher;
import phishtrace.crypto.*;

public class Benchmark {
    interface Task { void run() throws Exception; }

    static double ms(Task task) throws Exception {
        for (int i = 0; i < 3; i++) task.run(); // pemanasan JVM
        long start = System.nanoTime();
        for (int i = 0; i < 10; i++) task.run();
        return (System.nanoTime() - start) / 1e7; // rata-rata 10 repetisi
    }

    public static void main(String[] args) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(3072);
        KeyPair enc = g.generateKeyPair(), sig = g.generateKeyPair();
        var aes = EncryptionService.newAesKey();
        List<String> rows = new ArrayList<>(List.of("size_kb,sha256_ms,aes_enc_ms,aes_dec_ms,oaep_wrap_ms,oaep_unwrap_ms,pss_sign_ms,pss_verify_ms"));
        for (int kb : new int[]{10, 100, 1024, 5120, 10240}) {
            byte[] data = new byte[kb * 1024], aad = new byte[0];
            new SecureRandom().nextBytes(data);
            byte[] nonce = EncryptionService.newNonce();
            byte[] cipher = EncryptionService.aesGcm(Cipher.ENCRYPT_MODE, aes, nonce, aad, data);
            byte[] wrapped = EncryptionService.wrap(aes, enc.getPublic());
            byte[] signature = SignatureService.sign(data, sig.getPrivate());
            rows.add(String.format(Locale.ROOT, "%d,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f", kb,
                    ms(() -> HashService.sha256(data)),
                    // nonce baru di setiap enkripsi: nonce tidak boleh dipakai ulang
                    ms(() -> EncryptionService.aesGcm(Cipher.ENCRYPT_MODE, aes, EncryptionService.newNonce(), aad, data)),
                    ms(() -> EncryptionService.aesGcm(Cipher.DECRYPT_MODE, aes, nonce, aad, cipher)),
                    ms(() -> EncryptionService.wrap(aes, enc.getPublic())),
                    ms(() -> EncryptionService.unwrap(wrapped, enc.getPrivate())),
                    ms(() -> SignatureService.sign(data, sig.getPrivate())),
                    ms(() -> SignatureService.verify(data, signature, sig.getPublic()))));
        }
        Files.createDirectories(Path.of("results"));
        Files.write(Path.of("results/benchmark.csv"), rows);
        System.out.println("Java " + System.getProperty("java.version") + ", " + System.getProperty("os.name"));
        rows.forEach(System.out::println);
    }
}
