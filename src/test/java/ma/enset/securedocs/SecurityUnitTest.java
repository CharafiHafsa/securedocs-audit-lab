package ma.enset.securedocs;

import static org.junit.jupiter.api.Assertions.*;

import java.io.*;
import java.util.zip.*;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

class SecurityUnitTest {
    @Test void politiqueDeMotDePasse() {
        assertFalse(PasswordPolicy.isValid("court"));
        assertFalse(PasswordPolicy.isValid("passwordpassword"));
        assertFalse(PasswordPolicy.isValid("a".repeat(73)));
        assertTrue(PasswordPolicy.isValid("Une-phrase-tres-longue-42"));
    }

    @Test void chiffrementGcm() throws Exception {
        var crypto = new Crypto("cle-de-test");
        byte[] clear = "document".getBytes();
        byte[] enc = crypto.encrypt(clear);
        assertArrayEquals(clear, crypto.decrypt(enc));
        enc[enc.length - 1] ^= 1;
        assertThrows(java.security.GeneralSecurityException.class, () -> crypto.decrypt(enc));
    }

    @Test void limiteurParCompte() {
        var guard = new LoginAttemptGuard();
        for (int i = 0; i < 5; i++) assertEquals(0, guard.check("a@b.ma", "1.1.1.1"));
        assertTrue(guard.check("a@b.ma", "1.1.1.1") > 0);
        guard.reset("a@b.ma");
        assertEquals(0, guard.check("a@b.ma", "1.1.1.1"));
    }

    @Test void docxAvecMacroRefuse() throws IOException {
        var out = new ByteArrayOutputStream();
        try (var zip = new ZipOutputStream(out)) {
            zip.putNextEntry(new ZipEntry("word/vbaProject.bin"));
            zip.write(1);
        }
        assertThrows(ResponseStatusException.class,
            () -> FileContentValidator.validate("macro.docx", out.toByteArray()));
    }
}
