package in.sounodip.security_log_analyzer.core;

import java.time.Instant;

public record SecurityEvent(
        int lineNumber,
        Instant occurredAt,
        String host,
        String sourceIp,
        String username,
        Service service,
        Kind kind
) {
    public enum Service{SSH}

    public enum Kind{AUTH_FAILURE,AUTH_SUCCESS}
}
