package ma.enset.securedocs;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import javax.crypto.Cipher;
import javax.crypto.spec.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/** Chiffrement AES-256-GCM du contenu au repos. */
@Component
public class Crypto {
    private final SecretKeySpec key;
    Crypto(@Value("${app.data-key}") String s) throws GeneralSecurityException {
        key = new SecretKeySpec(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)), "AES");
    }
    byte[] encrypt(byte[] clear) throws GeneralSecurityException {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        var c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] out = c.doFinal(clear);
        return ByteBuffer.allocate(12 + out.length).put(iv).put(out).array();
    }
    byte[] decrypt(byte[] b) throws GeneralSecurityException {
        var c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, b, 0, 12));
        return c.doFinal(b, 12, b.length - 12);
    }
}
