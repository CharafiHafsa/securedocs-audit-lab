package ma.enset.securedocs;
import jakarta.persistence.*;
@Entity @Table(name = "users")
public class User {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) Long id;
    String name;
    @Column(unique = true, nullable = false) String email;
    @Column(nullable = false) String password;
    @Column(nullable = false) String role;
    protected User() {}
    User(String name, String email, String password, String role) { this.name = name; this.email = email; this.password = password; this.role = role; }
}
