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

@RestController @RequestMapping("/api/auth")
public class AuthController {
    record Credentials(@NotBlank @Email String email, @NotBlank String password, String role, String name) {}
    private final UserRepository users; private final PasswordEncoder enc; private final JwtEncoder jwt;
    AuthController(UserRepository u, PasswordEncoder e, JwtEncoder j) { users = u; enc = e; jwt = j; }

    @PostMapping("/register") @ResponseStatus(HttpStatus.CREATED)
    void register(@Valid @RequestBody Credentials c) {
        var email = c.email().toLowerCase();
        if (users.findByEmail(email).isPresent()) throw new ResponseStatusException(HttpStatus.CONFLICT, "Inscription impossible");
            // SEC-011 - Enforce USER role for public registration
            users.save(new User(c.name(), email, enc.encode(c.password()), "USER"));    }
    @PostMapping("/login")
    Map<String, String> login(@Valid @RequestBody Credentials c) {
        var email = c.email().toLowerCase();
        var u = users.findByEmail(email).filter(x -> enc.matches(c.password(), x.password)).orElse(null);
        if (u == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Identifiants invalides");
        }

        var claims = JwtClaimsSet.builder().subject(u.email).claim("role", u.role)
            .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(2592000)).build();
        var token = jwt.encode(JwtEncoderParameters.from(JwsHeader.with(MacAlgorithm.HS256).build(), claims)).getTokenValue();
        return Map.of("token", token, "role", u.role, "email", u.email);
    }
}
