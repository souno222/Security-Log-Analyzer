package in.sounodip.security_log_analyzer.core;

import java.time.Duration;
import java.time.Instant;
import java.util.*;

public final class DetectionEngine {
    private static final Duration WINDOW = Duration.ofMinutes(5);
    private static final int THRESHOLD = 5;

    public List<Alert> detect (List<SecurityEvent> events){
        var ordered = events.stream()
                .filter(event -> event.kind() == SecurityEvent.Kind.AUTH_FAILURE)
                .sorted(Comparator.comparing(SecurityEvent::occurredAt)
                        .thenComparingInt(SecurityEvent::lineNumber))
                .toList();
        var attempts = new HashMap<AccountScope, Deque<SecurityEvent>>();
        var lastAlertTimes = new HashMap<AccountScope, Instant>();
        var alerts = new ArrayList<Alert>();

        for(SecurityEvent event : ordered){
            var scope = new AccountScope(
                    event.host(),
                    event.sourceIp(),
                    event.username(),
                    event.service()
            );
            Deque<SecurityEvent> recent =
                    attempts.computeIfAbsent(scope,key -> new ArrayDeque<>());
            var cutoff = event.occurredAt().minus(WINDOW);

            while(!recent.isEmpty() && recent.getFirst().occurredAt().isBefore(cutoff)){
                recent.removeFirst();
            }

            recent.addLast(event);
            if(recent.size() > THRESHOLD){
                recent.removeFirst();
            }

            Instant lastAlert = lastAlertTimes.get(scope);
            if(recent.size() == THRESHOLD && (lastAlert == null || !lastAlert.isAfter(cutoff))){
                alerts.add(new Alert(
                        "PASSWORD_GUESSING","T1110.001","MEDIUM",
                        event, List.copyOf(recent)
                ));
                lastAlertTimes.put(scope, event.occurredAt());
            }
        }
        return List.copyOf(alerts);
    }
    
    public record AccountScope(
            String host,
            String sourceIp,
            String username,
            SecurityEvent.Service service
    ){}
    public record Alert(
            String rule,
            String technique,
            String severity,
            SecurityEvent trigger,
            List<SecurityEvent> evidence
    ){}
}
