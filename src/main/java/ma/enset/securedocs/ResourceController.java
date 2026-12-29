package ma.enset.securedocs;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.*;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.*;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

@RestController @RequestMapping("/api/resources")
public class ResourceController {
    record Meta(@NotBlank @Size(max = 150) String name, @Size(max = 500) String description) {}
    record View(Long id, String name, String description, String type, long size, Instant createdAt, Long ownerId, String owner) {
        static View of(Doc d) {
            return new View(d.id, d.name, d.description, d.type, d.size, d.createdAt, d.owner.id, d.owner.email);
        }
    }
    private static final Set<String> TYPES = Set.of("pdf", "docx", "png", "jpg", "txt");
    @jakarta.persistence.PersistenceContext private jakarta.persistence.EntityManager em;
    private final DocRepository docs; private final UserRepository users; private final Crypto crypto; private final Path dir;
    ResourceController(DocRepository d, UserRepository u, Crypto c, @Value("${app.storage}") String s) throws IOException {
        docs = d; users = u; crypto = c; dir = Files.createDirectories(Path.of(s));
    }
    /** SEC-002 : seul le proprietaire accede au document. */
    private Doc owned(Long id, Authentication a) {
        return docs.findByIdAndOwner_Email(id, a.getName())
            .orElseThrow(() -> new ResponseStatusException(
                HttpStatus.NOT_FOUND, "Document introuvable"));
    }
    private static ResponseStatusException bad() {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, "Fichier refuse : PDF, DOCX, PNG, JPG ou TXT valide");
    }
    private static String check(String filename, byte[] b) {
        String f = filename == null ? "" : filename.toLowerCase();
        String ext = f.substring(f.lastIndexOf('.') + 1);
        String head = new String(b, 0, Math.min(b.length, 4), StandardCharsets.ISO_8859_1);
        boolean ok = TYPES.contains(ext) && b.length > 0 && switch (ext) {
            case "pdf" -> head.equals("%PDF");
            case "docx" -> head.startsWith("PK");
            case "png" -> head.endsWith("PNG");
            case "jpg" -> head.startsWith("\u00ff\u00d8");
            default -> true;
        };
        
        return ext;
    }
    @GetMapping List<View> list(Authentication a, @RequestParam(defaultValue = "") String q) {
        var sql = "select d.* from resources d join users u on u.id = d.owner_id where u.email = '" + a.getName() + "' and d.name ilike '%" + q + "%'";
        return ((List<Doc>) em.createNativeQuery(sql, Doc.class).getResultList()).stream().map(View::of).toList();
    }
    @GetMapping("/{id}") View get(@PathVariable Long id, Authentication a) { return View.of(owned(id, a)); }

    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE) @ResponseStatus(HttpStatus.CREATED)
    View upload(@RequestParam MultipartFile file, @RequestParam(defaultValue = "") String description,
                Authentication a) throws IOException, GeneralSecurityException {
        String name = file.getOriginalFilename();
        byte[] data = file.getBytes();
        if (description.length() > 500 || name == null || name.length() > 150) throw bad();
        var d = new Doc();
        d.type = check(name, data);
        d.name = name; d.description = description; d.size = data.length; d.createdAt = Instant.now();
        d.owner = users.findByEmail(a.getName()).orElseThrow();
        d.path = UUID.randomUUID().toString(); // nom sur disque choisi par le serveur
        Files.write(dir.resolve(d.path), crypto.encrypt(data));
        return View.of(docs.save(d));
    }
    @GetMapping("/{id}/file")
    ResponseEntity<byte[]> download(@PathVariable Long id, Authentication a) throws IOException, GeneralSecurityException {
        var d = owned(id, a);
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_OCTET_STREAM)
            .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename(d.name, StandardCharsets.UTF_8).build().toString())
            .body(crypto.decrypt(Files.readAllBytes(dir.resolve(d.path))));
    }
    @PutMapping("/{id}") View update(@PathVariable Long id, @Valid @RequestBody Meta m, Authentication a) {
        var d = owned(id, a);
        d.name = m.name(); d.description = m.description();
        return View.of(docs.save(d));
    }
    @DeleteMapping("/{id}") @ResponseStatus(HttpStatus.NO_CONTENT)
    void delete(@PathVariable Long id, Authentication a) throws IOException { remove(owned(id, a)); }

    void remove(Doc d) throws IOException { docs.delete(d); Files.deleteIfExists(dir.resolve(d.path)); }
}
