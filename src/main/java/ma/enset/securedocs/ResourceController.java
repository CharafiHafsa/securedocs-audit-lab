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
    // SEC-004 - Secure file upload validation
    private static String check(String filename, byte[] data) {
        if (filename == null || filename.isBlank()
                || filename.length() > 150
                || filename.contains("/")
                || filename.contains("\\")
                || filename.startsWith(".")
                || filename.chars().anyMatch(Character::isISOControl)
                || data.length == 0) {
            throw bad();
        }
        int dot = filename.lastIndexOf('.');
        if (dot <= 0 || dot == filename.length() - 1) {
            throw bad();
        }
        String ext = filename.substring(dot + 1)
            .toLowerCase(Locale.ROOT);
        if (!TYPES.contains(ext)) {
            throw bad();
        }
        boolean ok = switch (ext) {
            case "pdf" -> hasSignature(data, "255044462D");
            case "docx" -> isDocx(data);
            case "png" -> hasSignature(data, "89504E470D0A1A0A");
            case "jpg" -> hasSignature(data, "FFD8FF");
            case "txt" -> isText(data);
            default -> false;
        };
        if (!ok) {
            throw bad();
        }
        return ext;
    }
    private static boolean hasSignature(byte[] data, String hex) {
        byte[] signature = HexFormat.of().parseHex(hex);

        return data.length >= signature.length
            && Arrays.equals(
                data, 0, signature.length,
                signature, 0, signature.length
            );
    }
    private static boolean isText(byte[] data) {
        try {
            String content = StandardCharsets.UTF_8
                .newDecoder()
                .decode(java.nio.ByteBuffer.wrap(data))
                .toString();

            return content.chars().noneMatch(c ->
                Character.isISOControl(c)
                && c != '\n' && c != '\r' && c != '\t'
            );

        } catch (java.nio.charset.CharacterCodingException e) {
            return false;
        }
    }
    private static boolean isDocx(byte[] data) {

        Set<String> entries = new HashSet<>();
        long totalSize = 0;
        int entryCount = 0;

        try (var zip = new java.util.zip.ZipInputStream(
                new java.io.ByteArrayInputStream(data))) {

            java.util.zip.ZipEntry entry;
            byte[] buffer = new byte[8192];

            while ((entry = zip.getNextEntry()) != null) {

                if (++entryCount > 1000) {
                    return false;
                }

                entries.add(entry.getName());

                int count;

                while ((count = zip.read(buffer)) != -1) {
                    totalSize += count;

                    if (totalSize > 50L * 1024 * 1024) {
                        return false;
                    }
                }

                zip.closeEntry();
            }

            return entries.contains("[Content_Types].xml")
                && entries.contains("_rels/.rels")
                && entries.contains("word/document.xml");

        } catch (IOException e) {
            return false;
        }
    }
    // SEC-007 - Prevent SQL Injection using parameterized JPA queries
    @GetMapping
    List<View> list(Authentication a,
                    @RequestParam(defaultValue = "") String q) {

        return docs.findByOwnerEmailAndNameContainingIgnoreCase(
                a.getName(), q
            )
            .stream()
            .map(View::of)
            .toList();
    }
    @GetMapping("/{id}") View get(@PathVariable Long id, Authentication a) { return View.of(owned(id, a)); }

    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE) @ResponseStatus(HttpStatus.CREATED)
    View upload(@RequestParam MultipartFile file, @RequestParam(defaultValue = "") String description,
                Authentication a) throws IOException, GeneralSecurityException {
        // SEC-004 - Reject empty and oversized files
        if (file.isEmpty() || file.getSize() > 10L * 1024 * 1024) {
            throw bad();
        }

        String name = file.getOriginalFilename();
        byte[] data = file.getBytes();
        if (description.length() > 500 || name == null || name.length() > 150) throw bad();
        var d = new Doc();
        d.type = FileContentValidator.validate(name, data);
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
    @PutMapping("/{id}")
    View update(
        @PathVariable Long id,
        @Valid @RequestBody Meta m,
        Authentication a
    ) {
        var d = owned(id, a);

        // SEC-004 - Prevent inconsistent file extension
        String newExtension =
            FileContentValidator.extension(m.name());

        if (!newExtension.equals(d.type)) {
            throw new ResponseStatusException(
                HttpStatus.BAD_REQUEST,
                "Modification du type de fichier interdite"
            );
        }

        d.name = m.name();
        d.description = m.description();

        return View.of(docs.save(d));
    }
    @DeleteMapping("/{id}") @ResponseStatus(HttpStatus.NO_CONTENT)
    void delete(@PathVariable Long id, Authentication a) throws IOException { remove(owned(id, a)); }

    void remove(Doc d) throws IOException { docs.delete(d); Files.deleteIfExists(dir.resolve(d.path)); }
}
