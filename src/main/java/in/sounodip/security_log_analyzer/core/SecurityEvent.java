package in.sounodip.security_log_analyzer.core;

import java.time.Instant;

public record SecurityEvent(
        int lineNumber,
        Instant occurredAt,
        String host,
        String sourceIp,
        String username,
        String actor,
        Service service,
        Kind kind,
        boolean credentialSignal,
        Integer windowsEventId,
        String sourceRecordId,
        Integer windowsLogonType
) {
    public SecurityEvent(
            int lineNumber,
            Instant occurredAt,
            String host,
            String sourceIp,
            String username,
            Service service,
            Kind kind
    ){
        this(lineNumber, occurredAt, host, sourceIp, username, null, service, kind,
                kind == Kind.AUTH_FAILURE, null, null, null);
    }
    public enum Service{
        SSH,
        WINDOWS_NETWORK,
        WINDOWS_REMOTE_INTERACTIVE,
        WINDOWS_OTHER
    }

    public enum Kind{
        AUTH_FAILURE,
        AUTH_SUCCESS,
        ACCOUNT_CREATED}
}
