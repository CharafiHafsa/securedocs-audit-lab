package ma.enset.securedocs;
import java.nio.charset.StandardCharsets;
import javax.crypto.spec.SecretKeySpec;
import com.nimbusds.jose.jwk.source.ImmutableSecret;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.security.oauth2.server.resource.authentication.*;
import org.springframework.security.web.SecurityFilterChain;
import java.util.List;
import org.springframework.web.cors.CorsConfiguration;
import java.time.Instant;
import org.springframework.security.oauth2.core.*;
@Configuration
public class SecurityConfig {
    private final SecretKeySpec key;
    SecurityConfig(@Value("${app.jwt-secret}") String s) {
        if (s.length() < 32) throw new IllegalStateException("JWT_SECRET : 32 caracteres minimum");
        key = new SecretKeySpec(s.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
    }
    @Bean PasswordEncoder encoder() { return new BCryptPasswordEncoder(12); }
    @Bean JwtEncoder jwtEncoder() { return new NimbusJwtEncoder(new ImmutableSecret<>(key)); }
    // SEC-010-C - Validate JWT lifetime
    @Bean
    JwtDecoder jwtDecoder(
        @Value("${app.jwt-ttl-seconds}") long ttlSeconds,
        RevokedTokenRepository revokedTokens
    ) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder
            .withSecretKey(key)
            .macAlgorithm(MacAlgorithm.HS256)
            .build();

        OAuth2TokenValidator<Jwt> lifetimeValidator = token -> {

            Instant issuedAt = token.getIssuedAt();
            Instant expiresAt = token.getExpiresAt();
            Instant now = Instant.now();

            boolean valid =
                issuedAt != null
                && expiresAt != null
                && !issuedAt.isAfter(now)
                && expiresAt.isAfter(now)
                && expiresAt.isAfter(issuedAt)
                && !expiresAt.isAfter(
                    issuedAt.plusSeconds(ttlSeconds)
                );

            if (valid
                && token.getId() != null
                && !token.getId().isBlank()
                && !revokedTokens.existsById(token.getId())) {
                return OAuth2TokenValidatorResult.success();
            }

            return OAuth2TokenValidatorResult.failure(
                new OAuth2Error(
                    "invalid_token",
                    "Invalid token lifetime",
                    null
                )
            );
        };

        decoder.setJwtValidator(
            new DelegatingOAuth2TokenValidator<>(
                JwtValidators.createDefault(),
                lifetimeValidator
            )
        );

        return decoder;
    }

    @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {
        var roles = new JwtGrantedAuthoritiesConverter();
        roles.setAuthoritiesClaimName("role");
        roles.setAuthorityPrefix("ROLE_");
        var conv = new JwtAuthenticationConverter();
        conv.setJwtGrantedAuthoritiesConverter(roles);
        return http.csrf(c -> c.disable()) // jeton en en-tete, aucun cookie
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            // SEC-008 - Content Security Policy and clickjacking protection
            .headers(headers -> headers
                .frameOptions(frame -> frame.deny())
                .contentSecurityPolicy(csp -> csp.policyDirectives(
                    "default-src 'self'; " +
                    "script-src 'self'; " +
                    "style-src 'self'; " +
                    "img-src 'self' data:; " +
                    "connect-src 'self'; " +
                    "object-src 'none'; " +
                    "frame-ancestors 'none'; " +
                    "base-uri 'self'; " +
                    "form-action 'self'"
                ))
            )
            // SEC-006 - Restrictive CORS configuration
            .cors(cors -> cors.configurationSource(request -> {
                var config = new CorsConfiguration();

                config.setAllowedOrigins(List.of(
                    "http://localhost:8080",
                    "http://127.0.0.1:8080"
                ));

                config.setAllowedMethods(List.of(
                    "GET", "POST", "PUT", "DELETE", "OPTIONS"
                ));

                config.setAllowedHeaders(List.of(
                    "Authorization", "Content-Type"
                ));

                config.setAllowCredentials(false);

                return config;
            }))
            .authorizeHttpRequests(a -> a

                // SEC-001 - Actuator protection
                .requestMatchers("/actuator/health").permitAll()
                .requestMatchers("/actuator/**").denyAll()

                // Public endpoints
                .requestMatchers("/", "/index.html", "/app.js",
                    "/style.css", "/error",
                    "/api/auth/login", "/api/auth/register",
                    "/swagger-ui.html", "/swagger-ui/**",
                    "/v3/api-docs/**").permitAll()
                // SEC-003 - Restrict administrative endpoints
                .requestMatchers("/api/admin/**").hasRole("ADMIN")
                .anyRequest().authenticated())
            .oauth2ResourceServer(o -> o.jwt(j -> j.jwtAuthenticationConverter(conv)))
            .build();
    }
}
