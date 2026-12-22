package in.sounodip.security_log_analyzer.core;


import java.time.Instant;
import java.time.ZoneId;
import java.util.List;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class LinuxAuthParserTest {

    @Test
    void parsesSshEventsAndReportsMalformedLines() {
        String log = """
                Dec  1 12:00:00 web-01 sshd[42]: Failed password for invalid user demo from 192.0.2.10 port 50100 ssh2
                Dec  1 12:01:00 web-01 sshd[43]: Accepted publickey for demo from 192.0.2.10 port 50101 ssh2
                Dec  1 12:02:00 web-01 cron[1]: job finished
                Dec  1 12:03:00 web-01 sshd[44]: Failed password for demo from invalid-address port 50102 ssh2
                """;

        var result = new LinuxAuthParser().parse(log, 2026, ZoneId.of("Asia/Kolkata"));

        assertEquals(2, result.events().size(),
                () -> "ignored=" + result.ignoredCount()
                        + ", malformed=" + result.malformedLines());        assertEquals(Instant.parse("2026-12-01T06:30:00Z"), result.events().getFirst().occurredAt());
        assertEquals("demo", result.events().getFirst().username());
        assertEquals(SecurityEvent.Kind.AUTH_FAILURE, result.events().getFirst().kind());
        assertEquals(SecurityEvent.Kind.AUTH_SUCCESS, result.events().get(1).kind());
        assertEquals(1, result.ignoredCount());
        assertEquals(List.of(4), result.malformedLines());
    }
}
