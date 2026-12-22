import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import phishtrace.crypto.*;
import phishtrace.service.EvidenceService;

public class SecurityTest {
    public static void main(String[] args) throws Exception {
        Path tmp = Files.createTempDirectory("pt");
        EvidenceService s = new EvidenceService(new KeyManagementService(tmp.resolve("k.p12"), "rahasia123".toCharArray()));
        byte[] mail = Files.readAllBytes(Path.of("samples/phishing.eml"));
        Path dir = s.secure(mail, "phishing.eml", tmp);
        check("Paket asli valid", java.util.Arrays.equals(mail, s.verify(dir)));
        for (String name : new String[]{"evidence.enc", "report.txt", "manifest.properties", "manifest.sig"}) {
            Path f = dir.resolve(name);
            byte[] good = Files.readAllBytes(f), bad = good.clone();
            bad[bad.length / 2] ^= 1;
            Files.write(f, bad);
            boolean rejected = false;
            try { s.verify(dir); } catch (Exception e) { rejected = true; }
            check("Manipulasi " + name + " ditolak", rejected);
            Files.write(f, good);
        }

        rejects("Password salah", () -> new KeyManagementService(tmp.resolve("k.p12"), "salah123".toCharArray()));
        Files.write(tmp.resolve("rusak.p12"), new byte[]{1, 2, 3});
        rejects("KeyStore rusak", () -> new KeyManagementService(tmp.resolve("rusak.p12"), "rahasia123".toCharArray()));

        rejects("Kunci investigator lain", () -> new EvidenceService(
                new KeyManagementService(tmp.resolve("lain.p12"), "lain12345".toCharArray())).verify(dir));
        char[] secret = "rahasia123".toCharArray();
        new KeyManagementService(tmp.resolve("k.p12"), secret);
        check("Password dihapus dari array", secret[0] == 0);

        Path other = s.secure(mail, "phishing.eml", tmp);
        for (String n : new String[]{"manifest.properties", "manifest.sig"})
            Files.copy(other.resolve(n), dir.resolve(n), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        rejects("Manifest kasus lain", () -> s.verify(dir));
        Files.delete(other.resolve("evidence.enc"));
        rejects("File bukti hilang", () -> s.verify(other));

        String mime = "Subject: =?UTF-8?B?U2VnZXJh?=\nContent-Type: multipart/mixed; boundary=x\n\n"
                + "--x\nContent-Type: text/plain; charset=ISO-8859-1\nContent-Transfer-Encoding: quoted-printable\n\ncaf=E9\n"
                + "--x\nContent-Disposition: attachment; filename=\"a.exe\"\n\nRAHASIA\n--x--\n";
        var m = phishtrace.service.EmailParser.parse(mime.getBytes());
        check("Multipart, encoding, lampiran", m.header("Subject").equals("Segera") && m.body().contains("caf\u00e9")
                && !m.body().contains("RAHASIA") && m.attachments().contains("a.exe"));

        String nested = "Received: a\nReceived: b\nContent-Type: multipart/mixed; boundary=out\n\n"
                + "--out\nContent-Type: multipart/alternative; boundary=in\n\n"
                + "--in\nContent-Type: text/plain\n\nhalo\n"
                + "--in\nContent-Type: text/html\n\n<a href=\"http://192.0.2.1\">x</a>\n--in--\n"
                + "--out\nContent-Type: application/pdf\nContent-Disposition: attachment; filename*=UTF-8''tagihan%20baru.pdf\n\nISI\n--out--\n";
        var n = phishtrace.service.EmailParser.parse(nested.replace("\n", "\r\n").getBytes());
        check("Header duplikat", n.headerAll("Received").size() == 2);
        check("Nested multipart/alternative", n.body().contains("halo") && n.body().contains("192.0.2.1"));
        check("Nama lampiran filename*", n.attachments().contains("tagihan baru.pdf"));

        // --- Pengujian tambahan KeyManagementService ---
        KeyManagementService km = new KeyManagementService(tmp.resolve("k.p12"), "rahasia123".toCharArray());
        check("Alias valid enc & sign", km.publicKey("enc") != null && km.privateKey("sign") != null);
        rejects("Alias invalid 'other'", () -> km.publicKey("other"));
        rejects("Alias invalid ''", () -> km.privateKey(""));
        rejects("Alias invalid 'ENC'", () -> km.publicKey("ENC"));
        rejects("Alias null", () -> km.fingerprint(null));
        rejects("Pembuatan KeyStore password pendek", () -> new KeyManagementService(tmp.resolve("short.p12"), "123".toCharArray()));
        check("Tidak ada file KeyStore setengah jadi", !Files.exists(tmp.resolve("short.p12")));

        Path backupPath = tmp.resolve("backup.p12");
        km.backup(backupPath, false);
        check("Backup KeyStore dibuat", Files.isRegularFile(backupPath));
        rejects("Backup tanpa overwrite ditolak bila sudah ada", () -> km.backup(backupPath, false));
        Path restoredPath = tmp.resolve("restored.p12");
        KeyManagementService.restore(backupPath, restoredPath, "rahasia123".toCharArray(), false);
        KeyManagementService restoredKm = new KeyManagementService(restoredPath, "rahasia123".toCharArray());
        check("Restore KeyStore valid & konsisten",
                restoredKm.fingerprint("enc").equals(km.fingerprint("enc"))
                        && restoredKm.fingerprint("sign").equals(km.fingerprint("sign")));
        rejects("Restore dengan password salah",
                () -> KeyManagementService.restore(backupPath, tmp.resolve("bad-restore.p12"), "salah123".toCharArray(), true));
        rejects("Restore dari backup rusak",
                () -> KeyManagementService.restore(tmp.resolve("rusak.p12"), tmp.resolve("bad-restore2.p12"), "rahasia123".toCharArray(), true));

        // --- Pengujian tambahan HashService ---
        Path emptyFile = tmp.resolve("empty.bin");
        Files.write(emptyFile, new byte[0]);
        check("Hash empty file konsisten", HashService.sha256(emptyFile).equals(HashService.sha256(new byte[0])));
        byte[] small = "PhishTrace test data".getBytes(StandardCharsets.UTF_8);
        Path smallFile = tmp.resolve("small.bin");
        Files.write(smallFile, small);
        check("Hash file kecil identik dengan byte array", HashService.sha256(smallFile).equals(HashService.sha256(small)));
        byte[] smallFlipped = small.clone();
        smallFlipped[0] ^= 1;
        check("Perubahan satu byte mengubah hash", !HashService.sha256(small).equals(HashService.sha256(smallFlipped)));
        byte[] largeData = new byte[2 * 1024 * 1024]; // 2 MB
        new SecureRandom().nextBytes(largeData);
        Path largeFile = tmp.resolve("large.bin");
        Files.write(largeFile, largeData);
        check("Hash streaming file besar konsisten", HashService.sha256(largeFile).equals(HashService.sha256(largeData)));

        // --- Pengujian tambahan EncryptionService ---
        SecretKey aes1 = EncryptionService.newAesKey();
        SecretKey aes2 = EncryptionService.newAesKey();
        byte[] n1 = EncryptionService.newNonce();
        byte[] n2 = EncryptionService.newNonce();
        check("Nonce 12 byte & unik", n1.length == 12 && !Arrays.equals(n1, n2));
        byte[] aad = "CASE-TEST".getBytes(StandardCharsets.UTF_8);
        byte[] ct = EncryptionService.aesGcm(Cipher.ENCRYPT_MODE, aes1, n1, aad, small);
        check("Dekripsi AES-256-GCM valid", Arrays.equals(small, EncryptionService.aesGcm(Cipher.DECRYPT_MODE, aes1, n1, aad, ct)));
        byte[] badCt = ct.clone();
        badCt[0] ^= 1;
        rejects("Ciphertext termanipulasi", () -> EncryptionService.aesGcm(Cipher.DECRYPT_MODE, aes1, n1, aad, badCt));
        byte[] badNonce = n1.clone();
        badNonce[0] ^= 1;
        rejects("Nonce termanipulasi", () -> EncryptionService.aesGcm(Cipher.DECRYPT_MODE, aes1, badNonce, aad, ct));
        rejects("AES key salah", () -> EncryptionService.aesGcm(Cipher.DECRYPT_MODE, aes2, n1, aad, ct));
        rejects("Nonce panjang invalid", () -> EncryptionService.aesGcm(Cipher.ENCRYPT_MODE, aes1, new byte[8], aad, small));
        SecretKey aes128 = new SecretKeySpec(new byte[16], "AES");
        rejects("AES key bukan 256 bit", () -> EncryptionService.aesGcm(Cipher.ENCRYPT_MODE, aes128, n1, aad, small));

        // --- Pengujian tambahan SignatureService ---
        byte[] sig = SignatureService.sign(small, km.privateKey("sign"));
        check("Signature valid diverifikasi", SignatureService.verify(small, sig, km.publicKey("sign")));
        check("Signature gagal pada data berubah", !SignatureService.verify(smallFlipped, sig, km.publicKey("sign")));
        byte[] badSig = sig.clone();
        badSig[0] ^= 1;
        check("Signature palsu ditolak", !SignatureService.verify(small, badSig, km.publicKey("sign")));
        check("Signature malformed ditangani aman", !SignatureService.verify(small, new byte[]{1, 2, 3}, km.publicKey("sign")));
        check("Signature gagal dengan public key salah", !SignatureService.verify(small, sig, km.publicKey("enc")));

        // --- Pengujian tambahan EvidenceService ---
        Path extraTestDir = s.secure(mail, "phishing.eml", tmp);
        Path extraFile = extraTestDir.resolve("intruder.txt");
        Files.writeString(extraFile, "unauthorized");
        rejects("File tambahan tidak diizinkan", () -> s.verify(extraTestDir));
        Files.delete(extraFile);
        check("Paket kembali valid setelah file tambahan dihapus", Arrays.equals(mail, s.verify(extraTestDir)));
    }

    interface Task { void run() throws Exception; }

    static void rejects(String name, Task task) {
        boolean rejected = false;
        try { task.run(); } catch (Exception e) { rejected = true; }
        check(name + " ditolak", rejected);
    }

    static void check(String name, boolean ok) {
        System.out.println((ok ? "LULUS " : "GAGAL ") + name);
        if (!ok) System.exit(1);
    }
}
