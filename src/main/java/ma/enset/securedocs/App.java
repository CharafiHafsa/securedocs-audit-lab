package ma.enset.securedocs;
import org.springframework.boot.*;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.security.crypto.password.PasswordEncoder;
import io.swagger.v3.oas.annotations.OpenAPIDefinition;
import io.swagger.v3.oas.annotations.security.*;
import io.swagger.v3.oas.annotations.enums.SecuritySchemeType;

@SpringBootApplication
@OpenAPIDefinition(security = @SecurityRequirement(name = "jwt"))
@SecurityScheme(name = "jwt", type = SecuritySchemeType.HTTP, scheme = "bearer", bearerFormat = "JWT")
public class App {
    public static void main(String[] a) { SpringApplication.run(App.class, a); }

    @Bean CommandLineRunner admin(UserRepository users, PasswordEncoder enc,
            @Value("${app.admin-email}") String email, @Value("${app.admin-password}") String pwd) {
        return args -> {

            // SEC-010-B - Enforce administrator password policy
            if (!PasswordPolicy.isValid(pwd)) {
                throw new IllegalStateException(
                    "ADMIN_PASSWORD non conforme a la politique de securite"
                );
            }

            String mail = email.trim().toLowerCase();
            User u = users.findByEmail(mail).orElseGet(() -> new User("Administrateur", mail, "", "ADMIN"));
            u.password = enc.encode(pwd);
            u.role = "ADMIN";
            users.save(u);
        };
    }
}
