package in.sounodip.security_log_analyzer.core;


import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DetectionEngineTest {

    private final DetectionEngine engine = new DetectionEngine();

    @Test
    void createsOneAlertWithOrderedEvidenceAtTheWindowBoundary() {
        var alerts = engine.detect(List.of(
                failure(5, 300), failure(2, 60), failure(3, 120),
                failure(4, 180), failure(1, 0), failure(6, 301)));

        assertEquals(1, alerts.size());
        var alert = alerts.getFirst();
        assertEquals("PASSWORD_GUESSING", alert.rule());
        assertEquals(List.of(1, 2, 3, 4, 5),
                alert.evidence().stream().map(SecurityEvent::lineNumber).toList());
    }

    @Test
    void skipsFiveFailuresWhenTheOldestFallsOutsideTheWindow() {
        var alerts = engine.detect(List.of(
                failure(1, 0), failure(2, 60), failure(3, 120),
                failure(4, 180), failure(5, 301)));

        assertTrue(alerts.isEmpty());
    }

    private static SecurityEvent failure(int lineNumber, long seconds) {
        return new SecurityEvent(
                lineNumber,
                Instant.parse("2026-12-01T12:00:00Z").plusSeconds(seconds),
                "web-01", "192.0.2.10", "demo",
                SecurityEvent.Service.SSH, SecurityEvent.Kind.AUTH_FAILURE);
    }
}
