package ma.enset.securedocs;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;
public interface DocRepository extends JpaRepository<Doc, Long> {
    List<Doc> findByOwnerEmailAndNameContainingIgnoreCase(String email, String q);
}
