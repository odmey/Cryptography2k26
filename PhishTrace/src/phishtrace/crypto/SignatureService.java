package phishtrace.crypto;

import java.security.*;
import java.security.interfaces.RSAKey;
import java.security.spec.*;
import java.util.Objects;

/** Layanan tanda tangan digital RSA-PSS (SHA-256, MGF1-SHA-256, salt 32 byte). */
public class SignatureService {
    private static final int SALT_LENGTH_BYTES = 32;
    private static final int TRAILER_FIELD = 1;

    private static Signature pss() throws GeneralSecurityException {
        Signature s = Signature.getInstance("RSASSA-PSS");
        s.setParameter(new PSSParameterSpec("SHA-256", "MGF1",
                MGF1ParameterSpec.SHA256, SALT_LENGTH_BYTES, TRAILER_FIELD));
        return s;
    }

    private static void validateRsaKey(Key key) throws InvalidKeyException {
        Objects.requireNonNull(key, "Kunci RSA tidak boleh null");
        if (!(key instanceof RSAKey rsaKey)) {
            throw new InvalidKeyException("Kunci tanda tangan harus bertipe RSA");
        }
        if (rsaKey.getModulus().bitLength() < 2048) {
            throw new InvalidKeyException("Panjang kunci RSA terlalu lemah (minimal 2048 bit, disarankan 3072 bit)");
        }
    }

    public static byte[] sign(byte[] data, PrivateKey key) throws GeneralSecurityException {
        Objects.requireNonNull(data, "Data yang ditandatangani tidak boleh null");
        validateRsaKey(key);
        Signature s = pss();
        s.initSign(key);
        s.update(data);
        return s.sign();
    }

    public static boolean verify(byte[] data, byte[] sig, PublicKey key) throws GeneralSecurityException {
        Objects.requireNonNull(data, "Data yang diverifikasi tidak boleh null");
        Objects.requireNonNull(sig, "Signature tidak boleh null");
        validateRsaKey(key);
        if (sig.length == 0) {
            return false;
        }
        Signature s = pss();
        s.initVerify(key);
        s.update(data);
        try {
            return s.verify(sig);
        } catch (SignatureException malformed) {
            return false;
        }
    }
}
