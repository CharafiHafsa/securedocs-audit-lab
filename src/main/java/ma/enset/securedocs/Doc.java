package ma.enset.securedocs;
import jakarta.persistence.*;
import java.time.Instant;
@Entity @Table(name = "resources")
public class Doc {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) Long id;
    String name; @Column(length = 500) String description; String type; long size; String path;
    Instant createdAt;
    @ManyToOne(optional = false) User owner;
}
