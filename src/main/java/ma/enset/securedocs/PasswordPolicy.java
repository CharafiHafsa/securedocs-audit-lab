package ma.enset.securedocs;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;

public final class PasswordPolicy {

    private static final Set<String> BLOCKED = Set.of(
        "passwordpassword",
        "password123456789",
        "123456789012345",
        "12345678901234567890",
        "qwertyuiopasdfgh",
        "azertyuiopqsdfgh",
        "motdepasse123456",
        "administrateur123",
        "administrateur2026",
        "securedocs123456",
        "securedocsadmin",
        "changemechangeme",
        "aaaaaaaaaaaaaaa"
    );

    private PasswordPolicy() {}

    // BCrypt input length protection
    public static boolean canVerify(String secret) {
        return secret != null
            && !secret.isEmpty()
            && secret.getBytes(StandardCharsets.UTF_8).length <= 72;
    }

    // Policy for new passwords
    public static boolean isValid(String secret) {

        if (!canVerify(secret)
                || secret.codePointCount(0, secret.length()) < 15) {
            return false;
        }

        return !BLOCKED.contains(
            secret.toLowerCase(Locale.ROOT)
        );
    }
}