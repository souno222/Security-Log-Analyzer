package in.sounodip.security_log_analyzer.core;

import java.time.Duration;
import java.time.Instant;
import java.util.*;

public final class DetectionEngine {

    private final Settings settings;

    public DetectionEngine() {
        this(Settings.defaults());
    }

    public DetectionEngine(Settings settings) {
        this.settings = settings;
    }

    public List<Alert> detect(List<SecurityEvent> events) {
        var ordered = events.stream()
                .sorted(Comparator.comparing(SecurityEvent::occurredAt)
                        .thenComparingInt(SecurityEvent::lineNumber))
                .toList();

        var alerts = new ArrayList<Alert>();

        // Rule 1: Password Guessing (T1110.001)
        var guessingWindows = new HashMap<AccountScope, Deque<SecurityEvent>>();
        var guessingLastAlert = new HashMap<AccountScope, Instant>();

        // Rule 2: Password Spraying (T1110.003)
        var sprayWindows = new HashMap<SourceScope, Deque<SecurityEvent>>();
        var sprayUserCounts = new HashMap<SourceScope, Map<String, Integer>>();
        var sprayLastAlert = new HashMap<SourceScope, Instant>();

        // Rule 3: Success After Failures (T1078)
        var successFailureWindows = new HashMap<AccountScope, Deque<SecurityEvent>>();

        for (SecurityEvent event : ordered) {
            if (event.sourceIp() == null) {
                continue;
            }
            if (event.service() == SecurityEvent.Service.WINDOWS_OTHER) {
                continue;
            }

            var accountScope = new AccountScope(
                    event.host(), event.sourceIp(), event.username(), event.service());
            var sourceScope = new SourceScope(
                    event.host(), event.sourceIp(), event.service());

            if (event.kind() == SecurityEvent.Kind.AUTH_FAILURE && event.credentialSignal()) {
                // --- Rule 1: Password Guessing ---
                var gDeque = guessingWindows.computeIfAbsent(accountScope, k -> new ArrayDeque<>());
                Instant gCutoff = event.occurredAt().minus(settings.guessingWindow());
                while (!gDeque.isEmpty() && gDeque.getFirst().occurredAt().isBefore(gCutoff)) {
                    gDeque.removeFirst();
                }
                gDeque.addLast(event);
                if (gDeque.size() > settings.guessingThreshold()) {
                    gDeque.removeFirst();
                }
                Instant lastGuess = guessingLastAlert.get(accountScope);
                if (gDeque.size() == settings.guessingThreshold()
                        && (lastGuess == null || !lastGuess.isAfter(gCutoff))) {
                    alerts.add(new Alert(
                            "PASSWORD_GUESSING", "T1110.001", "MEDIUM",
                            settings.guessingThreshold(), (int) settings.guessingWindow().toSeconds(),
                            event, List.copyOf(gDeque)));
                    guessingLastAlert.put(accountScope, event.occurredAt());
                }

                // --- Rule 2: Password Spraying ---
                var sDeque = sprayWindows.computeIfAbsent(sourceScope, k -> new ArrayDeque<>());
                var userCounts = sprayUserCounts.computeIfAbsent(sourceScope, k -> new HashMap<>());
                Instant sCutoff = event.occurredAt().minus(settings.sprayingWindow());
                while (!sDeque.isEmpty() && sDeque.getFirst().occurredAt().isBefore(sCutoff)) {
                    SecurityEvent evicted = sDeque.removeFirst();
                    userCounts.computeIfPresent(evicted.username(), (u, c) -> c > 1 ? c - 1 : null);
                }
                int distinctBefore = userCounts.size();
                sDeque.addLast(event);
                userCounts.merge(event.username(), 1, Integer::sum);
                int distinctAfter = userCounts.size();

                Instant lastSpray = sprayLastAlert.get(sourceScope);
                if (distinctBefore < settings.sprayingThreshold()
                        && distinctAfter >= settings.sprayingThreshold()
                        && (lastSpray == null || !lastSpray.isAfter(sCutoff))) {
                    alerts.add(new Alert(
                            "PASSWORD_SPRAYING", "T1110.003", "MEDIUM",
                            settings.sprayingThreshold(), (int) settings.sprayingWindow().toSeconds(),
                            event, latestPerAccount(sDeque)));
                    sprayLastAlert.put(sourceScope, event.occurredAt());
                }

                // --- Rule 3 tracking: failures prior to success ---
                var sfDeque = successFailureWindows.computeIfAbsent(accountScope, k -> new ArrayDeque<>());
                Instant sfCutoff = event.occurredAt().minus(settings.successWindow());
                while (!sfDeque.isEmpty() && sfDeque.getFirst().occurredAt().isBefore(sfCutoff)) {
                    sfDeque.removeFirst();
                }
                sfDeque.addLast(event);
            } else if (event.kind() == SecurityEvent.Kind.AUTH_SUCCESS && event.credentialSignal()) {
                // --- Rule 3: Success After Failures ---
                var sfDeque = successFailureWindows.get(accountScope);
                if (sfDeque != null && !sfDeque.isEmpty()) {
                    Instant sfCutoff = event.occurredAt().minus(settings.successWindow());
                    while (!sfDeque.isEmpty() && sfDeque.getFirst().occurredAt().isBefore(sfCutoff)) {
                        sfDeque.removeFirst();
                    }
                    if (sfDeque.size() >= settings.successFailureThreshold()) {
                        var evidence = new ArrayList<SecurityEvent>(sfDeque);
                        evidence.add(event);
                        alerts.add(new Alert(
                                "SUCCESS_AFTER_FAILURES", "T1078", "HIGH",
                                settings.successFailureThreshold(), (int) settings.successWindow().toSeconds(),
                                event, List.copyOf(evidence)));
                        sfDeque.clear();
                    }
                }
            }
        }

        return List.copyOf(alerts);
    }

    private static List<SecurityEvent> latestPerAccount(Deque<SecurityEvent> deque) {
        var byUser = new LinkedHashMap<String, SecurityEvent>();
        for (SecurityEvent e : deque) {
            byUser.put(e.username(), e);
        }
        return byUser.values().stream()
                .sorted(Comparator.comparing(SecurityEvent::occurredAt)
                        .thenComparingInt(SecurityEvent::lineNumber))
                .toList();
    }

    public record Settings(
            int guessingThreshold, Duration guessingWindow,
            int sprayingThreshold, Duration sprayingWindow,
            int successFailureThreshold, Duration successWindow
    ) {
        public static Settings defaults() {
            return new Settings(
                    5, Duration.ofMinutes(5),
                    5, Duration.ofMinutes(10),
                    5, Duration.ofMinutes(10)
            );
        }
    }

    public record AccountScope(String host, String sourceIp, String username, SecurityEvent.Service service) {}
    public record SourceScope(String host, String sourceIp, SecurityEvent.Service service) {}

    public record Alert(
            String rule,
            String technique,
            String severity,
            int threshold,
            int windowSeconds,
            SecurityEvent trigger,
            List<SecurityEvent> evidence
    ) {}
}