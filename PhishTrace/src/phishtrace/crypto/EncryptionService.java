package phishtrace.crypto;

import java.security.*;
import java.security.interfaces.RSAKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.Objects;
import javax.crypto.*;
import javax.crypto.spec.*;

/** Layanan enkripsi AES-256-GCM dan pembungkusan kunci RSA-OAEP (SHA-256, MGF1-SHA-256). */
public class EncryptionService {
    public static final int AES_KEY_BITS = 256;
    public static final int AES_KEY_BYTES = AES_KEY_BITS / 8;
    public static final int GCM_NONCE_BYTES = 12;
    public static final int GCM_TAG_BITS = 128;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public static SecretKey newAesKey() throws GeneralSecurityException {
        KeyGenerator g = KeyGenerator.getInstance("AES");
        g.init(AES_KEY_BITS, SECURE_RANDOM);
        return g.generateKey();
    }

    public static byte[] newNonce() {
        byte[] n = new byte[GCM_NONCE_BYTES];
        SECURE_RANDOM.nextBytes(n);
        return n;
    }

    /** mode = Cipher.ENCRYPT_MODE atau DECRYPT_MODE; tag 128 bit ada di akhir ciphertext. */
    public static byte[] aesGcm(int mode, SecretKey key, byte[] nonce, byte[] aad, byte[] data)
            throws GeneralSecurityException {
        if (mode != Cipher.ENCRYPT_MODE && mode != Cipher.DECRYPT_MODE) {
            throw new IllegalArgumentException("Mode cipher tidak valid");
        }
        Objects.requireNonNull(key, "Kunci AES tidak boleh null");
        Objects.requireNonNull(nonce, "Nonce tidak boleh null");
        Objects.requireNonNull(aad, "AAD tidak boleh null");
        Objects.requireNonNull(data, "Data tidak boleh null");
        if (!"AES".equalsIgnoreCase(key.getAlgorithm())) {
            throw new InvalidKeyException("Algoritma kunci harus AES");
        }
        byte[] encoded = key.getEncoded();
        if (encoded == null || encoded.length != AES_KEY_BYTES) {
            if (encoded != null) Arrays.fill(encoded, (byte) 0);
            throw new InvalidKeyException("Panjang kunci AES harus 256 bit (32 byte)");
        }
        Arrays.fill(encoded, (byte) 0);
        if (nonce.length != GCM_NONCE_BYTES) {
            throw new InvalidAlgorithmParameterException("Panjang nonce GCM harus 12 byte");
        }
        if (mode == Cipher.DECRYPT_MODE && data.length < GCM_TAG_BITS / 8) {
            throw new AEADBadTagException("Ciphertext terlalu pendek untuk authentication tag 128 bit");
        }

        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, key, new GCMParameterSpec(GCM_TAG_BITS, nonce));
        if (aad.length > 0) {
            c.updateAAD(aad);
        }
        return c.doFinal(data);
    }

    private static Cipher oaep(int mode, Key key) throws GeneralSecurityException {
        Objects.requireNonNull(key, "Kunci RSA tidak boleh null");
        if (!(key instanceof RSAKey rsaKey)) {
            throw new InvalidKeyException("Kunci harus bertipe RSA");
        }
        if (rsaKey.getModulus().bitLength() < 2048) {
            throw new InvalidKeyException("Panjang kunci RSA terlalu lemah (minimal 2048 bit, disarankan 3072 bit)");
        }
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPPadding");
        c.init(mode, key, new OAEPParameterSpec("SHA-256", "MGF1",
                MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
        return c;
    }

    public static byte[] wrap(SecretKey aes, PublicKey pub) throws GeneralSecurityException {
        Objects.requireNonNull(aes, "Kunci AES tidak boleh null");
        if (!"AES".equalsIgnoreCase(aes.getAlgorithm())) {
            throw new InvalidKeyException("Kunci yang dibungkus harus AES");
        }
        byte[] raw = aes.getEncoded();
        if (raw == null || raw.length != AES_KEY_BYTES) {
            if (raw != null) Arrays.fill(raw, (byte) 0);
            throw new InvalidKeyException("Panjang kunci AES harus 256 bit (32 byte)");
        }
        try {
            return oaep(Cipher.ENCRYPT_MODE, pub).doFinal(raw);
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    public static SecretKey unwrap(byte[] wrapped, PrivateKey priv) throws GeneralSecurityException {
        Objects.requireNonNull(wrapped, "Kunci terbungkus tidak boleh null");
        if (wrapped.length == 0) {
            throw new IllegalArgumentException("Kunci terbungkus tidak boleh kosong");
        }
        byte[] raw = oaep(Cipher.DECRYPT_MODE, priv).doFinal(wrapped);
        try {
            if (raw.length != AES_KEY_BYTES) {
                throw new InvalidKeyException("Hasil unwrap bukan kunci AES-256 yang valid");
            }
            return new SecretKeySpec(raw, "AES");
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }
}
