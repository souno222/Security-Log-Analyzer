package in.sounodip.security_log_analyzer.alert;

import in.sounodip.security_log_analyzer.core.DetectionEngine;
import in.sounodip.security_log_analyzer.core.SecurityEvent;
import in.sounodip.security_log_analyzer.repository.ImportRepository;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.sql.Types;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public class AlertRepository {

    private final JdbcClient jdbc;

    public AlertRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public void insertAlerts(UUID importId, List<DetectionEngine.Alert> alerts) {
        for (DetectionEngine.Alert alert : alerts) {
            UUID alertId = UUID.randomUUID();
            jdbc.sql("""
                    INSERT INTO alerts (
                        id, import_id, trigger_position, rule, severity,
                        attack_technique, triggered_at, threshold, window_seconds
                    ) VALUES (
                        :id, :importId, :triggerPosition, :rule, :severity,
                        :attackTechnique, :triggeredAt, :threshold, :windowSeconds
                    )
                    """)
                    .param("id", alertId)
                    .param("importId", importId)
                    .param("triggerPosition", alert.trigger().lineNumber())
                    .param("rule", alert.rule())
                    .param("severity", alert.severity())
                    .param("attackTechnique", alert.technique())
                    .param("triggeredAt", OffsetDateTime.ofInstant(alert.trigger().occurredAt(), ZoneOffset.UTC))
                    .param("threshold", 5)
                    .param("windowSeconds", 300)
                    .update();

            for (SecurityEvent ev : alert.evidence()) {
                jdbc.sql("""
                        INSERT INTO alert_events (alert_id, import_id, event_position)
                        VALUES (:alertId, :importId, :eventPosition)
                        """)
                        .param("alertId", alertId)
                        .param("importId", importId)
                        .param("eventPosition", ev.lineNumber())
                        .update();
            }
        }
    }

    public List<AlertSummary> findAlerts(String severity, String rule, Instant from, Instant to, int limit, int offset) {
        var sql = new StringBuilder("""
                SELECT a.id, a.import_id, a.rule, a.severity, a.attack_technique,
                       a.triggered_at, a.threshold, a.window_seconds,
                       e.host, host(e.source_ip) AS source_ip, e.account
                FROM alerts a
                JOIN security_events e
                  ON e.import_id = a.import_id AND e.position = a.trigger_position
                WHERE 1=1
                """);

        if (severity != null && !severity.isBlank()) {
            sql.append(" AND a.severity = :severity");
        }
        if (rule != null && !rule.isBlank()) {
            sql.append(" AND a.rule = :rule");
        }
        if (from != null) {
            sql.append(" AND a.triggered_at >= :fromTime");
        }
        if (to != null) {
            sql.append(" AND a.triggered_at <= :toTime");
        }
        sql.append(" ORDER BY a.triggered_at DESC, a.id ASC LIMIT :limit OFFSET :offset");

        var spec = jdbc.sql(sql.toString())
                .param("limit", limit)
                .param("offset", offset);

        if (severity != null && !severity.isBlank()) {
            spec = spec.param("severity", severity);
        }
        if (rule != null && !rule.isBlank()) {
            spec = spec.param("rule", rule);
        }
        if (from != null) {
            spec = spec.param("fromTime", OffsetDateTime.ofInstant(from, ZoneOffset.UTC));
        }
        if (to != null) {
            spec = spec.param("toTime", OffsetDateTime.ofInstant(to, ZoneOffset.UTC));
        }

        return spec.query((rs, rowNum) -> new AlertSummary(
                        rs.getObject("id", UUID.class),
                        rs.getObject("import_id", UUID.class),
                        rs.getString("rule"),
                        rs.getString("severity"),
                        rs.getString("attack_technique"),
                        rs.getObject("triggered_at", OffsetDateTime.class).toInstant(),
                        rs.getInt("threshold"),
                        rs.getInt("window_seconds"),
                        rs.getString("host"),
                        rs.getString("source_ip"),
                        rs.getString("account")
                ))
                .list();
    }
    public Optional<AlertDetail> findAlertDetail(UUID alertId) {
        var summaryOpt = jdbc.sql("""
                SELECT a.id, a.import_id, a.rule, a.severity, a.attack_technique,
                       a.triggered_at, a.threshold, a.window_seconds,
                       e.host, host(e.source_ip) AS source_ip, e.account
                FROM alerts a
                JOIN security_events e
                  ON e.import_id = a.import_id AND e.position = a.trigger_position
                WHERE a.id = :id
                """)
                .param("id", alertId)
                .query((rs, rowNum) -> new AlertSummary(
                        rs.getObject("id", UUID.class),
                        rs.getObject("import_id", UUID.class),
                        rs.getString("rule"),
                        rs.getString("severity"),
                        rs.getString("attack_technique"),
                        rs.getObject("triggered_at", OffsetDateTime.class).toInstant(),
                        rs.getInt("threshold"),
                        rs.getInt("window_seconds"),
                        rs.getString("host"),
                        rs.getString("source_ip"),
                        rs.getString("account")
                ))
                .optional();

        if (summaryOpt.isEmpty()) {
            return Optional.empty();
        }

        List<ImportRepository.StoredEvent> evidence = jdbc.sql("""
                SELECT e.position, e.occurred_at, e.host, host(e.source_ip) AS source_ip,
                       e.account, e.actor, e.service, e.kind
                FROM alert_events ae
                JOIN security_events e
                  ON e.import_id = ae.import_id AND e.position = ae.event_position
                WHERE ae.alert_id = :alertId
                ORDER BY e.occurred_at ASC, e.position ASC
                """)
                .param("alertId", alertId)
                .query((rs, rowNum) -> new ImportRepository.StoredEvent(
                        rs.getInt("position"),
                        rs.getObject("occurred_at", OffsetDateTime.class).toInstant(),
                        rs.getString("host"),
                        rs.getString("source_ip"),
                        rs.getString("account"),
                        rs.getString("actor"),
                        rs.getString("service"),
                        rs.getString("kind")
                ))
                .list();

        return Optional.of(new AlertDetail(summaryOpt.get(), evidence));
    }

    public record AlertSummary(
            UUID id, UUID importId, String rule, String severity, String attackTechnique,
            Instant triggeredAt, int threshold, int windowSeconds,
            String host, String sourceIp, String account
    ) {}

    public record AlertDetail(
            AlertSummary alert,
            List<ImportRepository.StoredEvent> evidence
    ) {}
}