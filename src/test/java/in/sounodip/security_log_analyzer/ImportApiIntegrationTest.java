package in.sounodip.security_log_analyzer;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.nio.charset.StandardCharsets;

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class ImportApiIntegrationTest {

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:17");

    @DynamicPropertySource
    static void registerProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
    }

    @Autowired
    MockMvc mockMvc;

    @Test
    void uploadReplayAndAlertEvidenceFlow() throws Exception {
        String log = """
                Jan 15 12:00:00 web-01 sshd[1001]: Failed password for demo from 192.0.2.10 port 51001 ssh2
                Jan 15 12:01:00 web-01 sshd[1002]: Failed password for demo from 192.0.2.10 port 51002 ssh2
                Jan 15 12:04:00 web-01 sshd[1005]: Failed password for demo from 192.0.2.10 port 51005 ssh2
                Jan 15 12:02:00 web-01 sshd[1003]: Failed password for demo from 192.0.2.10 port 51003 ssh2
                Jan 15 12:03:00 web-01 sshd[1004]: Failed password for demo from 192.0.2.10 port 51004 ssh2
                Jan 15 12:04:10 web-01 systemd[1]: Started Session 42 of User demo.
                Jan 15 12:04:20 web-01 sshd[1006]: Failed password for demo from not-an-ip port 51006 ssh2
                """;

        var file = new MockMultipartFile("file", "linux-guessing.log", "text/plain",
                log.getBytes(StandardCharsets.UTF_8));

        // First upload -> 201 Created
        String firstBody = mockMvc.perform(multipart("/api/imports")
                        .file(file)
                        .param("sourceFormat", "LINUX_AUTH")
                        .param("year", "2026")
                        .param("zone", "UTC"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.status").value("COMPLETED"))
                .andExpect(jsonPath("$.acceptedCount").value(5))
                .andExpect(jsonPath("$.ignoredCount").value(1))
                .andExpect(jsonPath("$.malformedCount").value(1))
                .andReturn().getResponse().getContentAsString();

        // Exact replay -> 200 OK with identical body
        mockMvc.perform(multipart("/api/imports")
                        .file(file)
                        .param("sourceFormat", "LINUX_AUTH")
                        .param("year", "2026")
                        .param("zone", "UTC"))
                .andExpect(status().isOk())
                .andExpect(content().json(firstBody));

        // Exactly 1 alert produced
        mockMvc.perform(get("/api/alerts"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)))
                .andExpect(jsonPath("$[0].rule").value("PASSWORD_GUESSING"));
    }

    @Test
    void windowsXmlWithDtdFailsSafely() throws Exception {
        String dtdXml = """
                <?xml version="1.0"?>
                <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
                <Events></Events>
                """;

        var file = new MockMultipartFile("file", "dtd.xml", "application/xml",
                dtdXml.getBytes(StandardCharsets.UTF_8));

        mockMvc.perform(multipart("/api/imports")
                        .file(file)
                        .param("sourceFormat", "WINDOWS_XML"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.status").value("FAILED"))
                .andExpect(jsonPath("$.errorSummary", containsString("Invalid or unsafe Windows XML")));
    }

    @Test
    void htmlEscapesUntrustedUsername() throws Exception {
        String log = """
                Jan 15 12:00:00 web-01 sshd[1001]: Failed password for <script>alert(1)</script> from 192.0.2.99 port 51001 ssh2
                """;
        var file = new MockMultipartFile("file", "xss.log", "text/plain",
                log.getBytes(StandardCharsets.UTF_8));

        String json = mockMvc.perform(multipart("/api/imports")
                        .file(file)
                        .param("sourceFormat", "LINUX_AUTH")
                        .param("year", "2026")
                        .param("zone", "UTC"))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();

        String id = json.split("\"id\":\"")[1].split("\"")[0];

        mockMvc.perform(get("/imports/" + id))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("&lt;script&gt;alert(1)&lt;/script&gt;")))
                .andExpect(content().string(not(containsString("<script>alert(1)</script>"))));
    }
}