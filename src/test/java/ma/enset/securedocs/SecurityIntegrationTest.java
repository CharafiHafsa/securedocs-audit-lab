package ma.enset.securedocs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecurityIntegrationTest {
    @Autowired MockMvc mvc;
    @Autowired UserRepository users;
    @Autowired DocRepository docs;
    @Autowired JwtEncoder encoder;

    String alice, bob;

    @BeforeEach void setUp() {
        alice = newUser();
        bob = newUser();
    }

    String newUser() {
        String mail = UUID.randomUUID() + "@test.ma";
        users.save(new User("u", mail, "x", "USER"));
        return mail;
    }

    String token(String mail, String role, Instant iat) {
        var claims = JwtClaimsSet.builder().id(UUID.randomUUID().toString()).subject(mail)
            .claim("role", role).issuedAt(iat).expiresAt(iat.plusSeconds(1800)).build();
        return "Bearer " + encoder.encode(JwtEncoderParameters.from(
            JwsHeader.with(MacAlgorithm.HS256).build(), claims)).getTokenValue();
    }

    String user(String mail) { return token(mail, "USER", Instant.now()); }

    int upload(String name, byte[] data) throws Exception {
        return mvc.perform(multipart("/api/resources")
                .file(new MockMultipartFile("file", name, "application/octet-stream", data))
                .header("Authorization", user(alice)))
            .andReturn().getResponse().getStatus();
    }

    long aliceDoc() throws Exception {
        assertEquals(201, upload("secret.txt", "secret".getBytes()));
        return docs.findByOwnerEmailAndNameContainingIgnoreCase(alice, "").get(0).id;
    }

    @Test void sec001_actuatorFerme() throws Exception {
        for (String path : new String[] {"env", "heapdump", "loggers", "configprops"})
            mvc.perform(get("/actuator/" + path)).andExpect(status().is4xxClientError());
    }

    @Test void sec002_idorBloque() throws Exception {
        long id = aliceDoc();
        String b = user(bob);
        mvc.perform(get("/api/resources/" + id).header("Authorization", b)).andExpect(status().isNotFound());
        mvc.perform(get("/api/resources/" + id + "/file").header("Authorization", b)).andExpect(status().isNotFound());
        mvc.perform(put("/api/resources/" + id).header("Authorization", b)
            .contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"x.txt\"}")).andExpect(status().isNotFound());
        mvc.perform(delete("/api/resources/" + id).header("Authorization", b)).andExpect(status().isNotFound());
        mvc.perform(get("/api/resources/" + id + "/file").header("Authorization", user(alice)))
            .andExpect(status().isOk()).andExpect(content().bytes("secret".getBytes()));
    }

    @Test void sec003_adminReserve() throws Exception {
        for (String path : new String[] {"users", "resources", "stats"}) {
            mvc.perform(get("/api/admin/" + path).header("Authorization", user(alice))).andExpect(status().isForbidden());
            mvc.perform(get("/api/admin/" + path).header("Authorization",
                token("admin@test.ma", "ADMIN", Instant.now()))).andExpect(status().isOk());
        }
    }

    @Test void sec004_fichiersInvalidesRefuses() throws Exception {
        assertEquals(400, upload("faux.pdf", "pas un pdf".getBytes()));
        assertEquals(400, upload("faux.png", "<script>".getBytes()));
        assertEquals(400, upload("shell.exe", "MZ".getBytes()));
        assertEquals(400, upload("../x.txt", "a".getBytes()));
        assertEquals(400, upload("vide.txt", new byte[0]));
        long id = aliceDoc();
        mvc.perform(put("/api/resources/" + id).header("Authorization", user(alice))
            .contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"x.pdf\"}")).andExpect(status().isBadRequest());
    }

    @Test void sec005_pasDeStackTrace() throws Exception {
        mvc.perform(get("/api/resources/abc").header("Authorization", user(alice)))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.message").value("Requete invalide"))
            .andExpect(jsonPath("$.trace").doesNotExist());
    }

    @Test void sec006_corsRestreint() throws Exception {
        mvc.perform(options("/api/resources").header("Origin", "http://evil.example")
            .header("Access-Control-Request-Method", "GET")).andExpect(status().isForbidden());
        mvc.perform(options("/api/resources").header("Origin", "http://localhost:8080")
            .header("Access-Control-Request-Method", "GET")).andExpect(status().isOk());
    }

    @Test void sec007_injectionSqlSansEffet() throws Exception {
        aliceDoc();
        for (String q : new String[] {"'", "' OR '1'='1", "%' OR 1=1 --"})
            mvc.perform(get("/api/resources").param("q", q).header("Authorization", user(alice)))
                .andExpect(status().isOk()).andExpect(jsonPath("$").isEmpty());
    }

    @Test void sec008_entetes() throws Exception {
        mvc.perform(get("/index.html"))
            .andExpect(header().string("X-Frame-Options", "DENY"))
            .andExpect(header().exists("Content-Security-Policy"));
    }

    @Test void sec010_forceBrute() throws Exception {
        String body = "{\"email\":\"" + alice + "\",\"password\":\"mauvais\"}";
        for (int i = 0; i < 6; i++)
            mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON).content(body)
                    .with(r -> { r.setRemoteAddr("10.0.0.9"); return r; }))
                .andExpect(status().is(i < 5 ? 401 : 429));
    }

    @Test void sec010_jetonsRefuses() throws Exception {
        String expired = token(alice, "USER", Instant.now().minusSeconds(3600));
        String[] parts = user(alice).split("\\.");
        String forged = parts[0] + "." + parts[1] + "." + "A".repeat(parts[2].length());
        for (String t : new String[] {expired, forged})
            mvc.perform(get("/api/resources").header("Authorization", t)).andExpect(status().isUnauthorized());
    }

    @Test void sec010_logoutRevoque() throws Exception {
        String t = user(alice);
        mvc.perform(post("/api/auth/logout").header("Authorization", t)).andExpect(status().isNoContent());
        mvc.perform(get("/api/resources").header("Authorization", t)).andExpect(status().isUnauthorized());
    }

    @Test void sec011_roleImpose() throws Exception {
        String mail = UUID.randomUUID() + "@test.ma";
        mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
            .content("{\"email\":\"" + mail + "\",\"password\":\"Une-phrase-tres-longue-42\",\"role\":\"ADMIN\"}"))
            .andExpect(status().isCreated());
        assertEquals("USER", users.findByEmail(mail).orElseThrow().role);
    }
}
