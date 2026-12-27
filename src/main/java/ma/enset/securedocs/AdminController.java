package ma.enset.securedocs;
import java.io.IOException;
import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
@RestController @RequestMapping("/api/admin")
public class AdminController {
    record UserView(Long id, String name, String email, String role) {}
    private final UserRepository users; private final DocRepository docs; private final ResourceController files;
    AdminController(UserRepository u, DocRepository d, ResourceController f) { users = u; docs = d; files = f; }
    @GetMapping("/users") List<UserView> users() {
        return users.findAll().stream().map(u -> new UserView(u.id, u.name, u.email, u.role)).toList();
    }
    @GetMapping("/resources") List<ResourceController.View> resources() {
        return docs.findAll().stream().map(ResourceController.View::of).toList();
    }
    @DeleteMapping("/resources/{id}") @ResponseStatus(HttpStatus.NO_CONTENT)
    void delete(@PathVariable Long id) throws IOException { files.remove(docs.findById(id).orElseThrow(
        () -> new org.springframework.web.server.ResponseStatusException(HttpStatus.NOT_FOUND))); }
    @GetMapping("/stats") Map<String, Long> stats() {
        return Map.of("utilisateurs", users.count(), "documents", docs.count(),
            "octets", docs.findAll().stream().mapToLong(d -> d.size).sum());
    }
}
