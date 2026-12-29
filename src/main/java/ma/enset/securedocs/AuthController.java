package ma.enset.securedocs;
import java.time.Instant;
import java.util.Map;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.nio.charset.StandardCharsets;
import org.springframework.beans.factory.annotation.Value;
import java.util.UUID;
import org.springframework.security.core.annotation.AuthenticationPrincipal;


@RestController @RequestMapping("/api/auth")
public class AuthController {
    record Credentials(@NotBlank @Email String email, @NotBlank String password, String role, String name) {}
    private final UserRepository users;
    private final PasswordEncoder enc;
    private final JwtEncoder jwt;
    // SEC-010-C - JWT expiration
    @Value("${app.jwt-ttl-seconds}")
    private long jwtTtlSeconds;
    // SEC-010-A - Brute force protection
    private final LoginAttemptGuard attemptGuard;
    private final RevokedTokenRepository revokedTokens;
    private static final Logger AUDIT =
        LoggerFactory.getLogger(AuthController.class);

    AuthController(
        UserRepository u,
        PasswordEncoder e,
        JwtEncoder j,
        LoginAttemptGuard attemptGuard,
        RevokedTokenRepository revokedTokens
    ) {
        users = u;
        enc = e;
        jwt = j;
        this.attemptGuard = attemptGuard;
        this.revokedTokens = revokedTokens;
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    void register(@Valid @RequestBody Credentials c) {

        var email = c.email().toLowerCase();
        String secret = c.password();

        // SEC-010-B - Enforce password policy
        if (secret.codePointCount(0, secret.length()) < 15
            || secret.getBytes(StandardCharsets.UTF_8).length > 72) {

            throw new ResponseStatusException(
                HttpStatus.BAD_REQUEST,
                "Mot de passe non conforme"
            );
        }

        if (users.findByEmail(email).isPresent()) {
            throw new ResponseStatusException(
                HttpStatus.CONFLICT,
                "Inscription impossible"
            );
        }

        // SEC-011 - Enforce USER role for public registration
        users.save(new User(
            c.name(),
            email,
            enc.encode(secret),
            "USER"
        ));
    }
    @PostMapping("/login")
    Map<String, String> login(
        @Valid @RequestBody Credentials c,
        HttpServletRequest request,
        HttpServletResponse response
    ) {
        var email = c.email().toLowerCase();

        // SEC-010-A - Brute force protection
        long waitSeconds = attemptGuard.check(
            email, request.getRemoteAddr()
        );

        if (waitSeconds > 0) {
            response.setHeader(
                "Retry-After", Long.toString(waitSeconds)
            );

            throw new ResponseStatusException(
                HttpStatus.TOO_MANY_REQUESTS,
                "Trop de tentatives. Reessayez plus tard."
            );
        }

        var u = users.findByEmail(email)
            .filter(x -> enc.matches(c.password(), x.password))
            .orElse(null);

        if (u == null) {
            AUDIT.warn("Authentication failed from {}",
                request.getRemoteAddr());

            throw new ResponseStatusException(
                HttpStatus.UNAUTHORIZED,
                "Identifiants invalides"
            );
        }

        attemptGuard.reset(email);

        // SEC-010-C - Short-lived access token
        Instant issuedAt = Instant.now();

        var claims = JwtClaimsSet.builder()
            .id(UUID.randomUUID().toString())
            .subject(u.email)
            .claim("role", u.role)
            .issuedAt(issuedAt)
            .expiresAt(issuedAt.plusSeconds(jwtTtlSeconds))
            .build();

        var token = jwt.encode(
            JwtEncoderParameters.from(
                JwsHeader.with(MacAlgorithm.HS256).build(),
                claims
            )
        ).getTokenValue();

        return Map.of(
            "token", token,
            "role", u.role,
            "email", u.email
        );
    }
    // SEC-010-C - Server-side JWT revocation
        @PostMapping("/logout")
        @ResponseStatus(HttpStatus.NO_CONTENT)
        void logout(@AuthenticationPrincipal Jwt token) {

            revokedTokens.deleteExpired(Instant.now());

            revokedTokens.save(new RevokedToken(
                token.getId(),
                token.getExpiresAt()
            ));
        }
}
