package ma.enset.securedocs;

import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface DocRepository extends JpaRepository<Doc, Long> {

    List<Doc> findByOwnerEmailAndNameContainingIgnoreCase(
        String email, String q
    );

    // SEC-002 - Enforce document ownership
    Optional<Doc> findByIdAndOwner_Email(Long id, String email);
}