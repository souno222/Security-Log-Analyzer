package in.sounodip.security_log_analyzer.imports;

import in.sounodip.security_log_analyzer.core.SecurityEvent;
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
public class ImportRepository {

    private final JdbcClient jdbc;

    public ImportRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public Optional<UUID> insertPendingIfAbsent(
            UUID id, String fingerprint, String filename,
            String sourceFormat, Integer sourceYear, String sourceZone, byte[] payload) {
            return jdbc.sql("""
                INSERT INTO imports (id, fingerprint, filename, source_format, source_year, source_zone, status, payload)
                VALUES (:id, :fingerprint, :filename, :sourceFormat, :sourceYear, :sourceZone, 'PENDING', :payload)
                ON CONFLICT (fingerprint) DO NOTHING
                RETURNING id
                """)
                .param("id", id)
                .param("fingerprint", fingerprint)
                .param("filename", filename)
                .param("sourceFormat", sourceFormat)
                .param("sourceYear", sourceYear, Types.INTEGER)
                .param("sourceZone", sourceZone, Types.VARCHAR)
                .param("payload", payload, Types.BINARY)
                .query(UUID.class)
                .optional();
    }

    public List<UUID> claimDuePendingImports(int limit) {
        return jdbc.sql("""
                UPDATE imports
                SET dispatch_after = now() + interval '60 seconds'
                WHERE id IN (
                    SELECT id
                    FROM imports
                    WHERE status = 'PENDING' AND dispatch_after <= now()
                    ORDER BY created_at ASC
                    LIMIT :limit
                    FOR UPDATE SKIP LOCKED
                )
                RETURNING id
                """)
                .param("limit", limit)
                .query(UUID.class)
                .list();
    }

    public Optional<ImportRecord> findByFingerprint(String fingerprint) {
        return jdbc.sql("""
                SELECT id, fingerprint, filename, source_format, source_year, source_zone,
                       status, payload, accepted_count, ignored_count, malformed_count,
                       error_summary, created_at, finished_at
                FROM imports WHERE fingerprint = :fingerprint
                """)
                .param("fingerprint", fingerprint)
                .query(this::mapImport)
                .optional();
    }

    public Optional<ImportRecord> findById(UUID id) {
        return jdbc.sql("""
                SELECT id, fingerprint, filename, source_format, source_year, source_zone,
                       status, payload, accepted_count, ignored_count, malformed_count,
                       error_summary, created_at, finished_at
                FROM imports WHERE id = :id
                """)
                .param("id", id)
                .query(this::mapImport)
                .optional();
    }

    public Optional<ImportRecord> lockById(UUID id) {
        return jdbc.sql("""
                SELECT id, fingerprint, filename, source_format, source_year, source_zone,
                       status, payload, accepted_count, ignored_count, malformed_count,
                       error_summary, created_at, finished_at
                FROM imports WHERE id = :id FOR UPDATE
                """)
                .param("id", id)
                .query(this::mapImport)
                .optional();
    }

    public void insertEvents(UUID importId, List<SecurityEvent> events) {
        for (SecurityEvent e : events) {
            jdbc.sql("""
        
                            INSERT INTO security_events (
            import_id, position, occurred_at, host, source_ip,
            account, actor, service, kind, credential_signal,
            windows_event_id, source_record_id, windows_logon_type
        ) VALUES (
            :importId, :position, :occurredAt, :host, CAST(:sourceIp AS inet),
            :account, :actor, :service, :kind, :credentialSignal,
            :windowsEventId, :sourceRecordId, :windowsLogonType
        )
        """)
                    .param("importId", importId)
                    .param("position", e.lineNumber())
                    .param("occurredAt", OffsetDateTime.ofInstant(e.occurredAt(), ZoneOffset.UTC))
                    .param("host", e.host())
                    .param("sourceIp", e.sourceIp(), Types.VARCHAR)
                    .param("account", e.username())
                    .param("actor", e.actor(), Types.VARCHAR)
                    .param("service", e.service().name())
                    .param("kind", e.kind().name())
                    .param("credentialSignal", e.credentialSignal())
                    .param("windowsEventId", e.windowsEventId(), Types.INTEGER)
                    .param("sourceRecordId", e.sourceRecordId(), Types.VARCHAR)
                    .param("windowsLogonType", e.windowsLogonType(), Types.INTEGER)
                    .update();
            }
    }

    public void markCompleted(UUID id, int accepted, int ignored, int malformed) {
        jdbc.sql("""
                UPDATE imports
                SET status = 'COMPLETED',
                    accepted_count = :accepted,
                    ignored_count = :ignored,
                    malformed_count = :malformed,
                    payload = NULL,
                    finished_at = now()
                WHERE id = :id
                """)
                .param("id", id)
                .param("accepted", accepted)
                .param("ignored", ignored)
                .param("malformed", malformed)
                .update();
    }

    public void markFailed(UUID id, String errorSummary) {
        jdbc.sql("""
                UPDATE imports
                SET status = 'FAILED',
                    error_summary = :errorSummary,
                    payload = NULL,
                    finished_at = now()
                WHERE id = :id
                """)
                .param("id", id)
                .param("errorSummary", errorSummary)
                .update();
    }

    public List<StoredEvent> findEventsByImportId(UUID importId, int limit, int offset) {
        return jdbc.sql("""
                SELECT position, occurred_at, host, host(source_ip) AS source_ip,
                       account, actor, service, kind
                FROM security_events
                WHERE import_id = :importId
                ORDER BY occurred_at ASC, position ASC
                LIMIT :limit OFFSET :offset
                """)
                .param("importId", importId)
                .param("limit", limit)
                .param("offset", offset)
                .query((rs, rowNum) -> new StoredEvent(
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
    }

    public List<ImportRecord> findRecent(int limit) {
        return jdbc.sql("""
                SELECT id, fingerprint, filename, source_format, source_year, source_zone,
                       status, NULL AS payload, accepted_count, ignored_count, malformed_count,
                       error_summary, created_at, finished_at
                FROM imports
                ORDER BY created_at DESC
                LIMIT :limit
                """)
                .param("limit", limit)
                .query(this::mapImport)
                .list();
    }

    private ImportRecord mapImport(java.sql.ResultSet rs, int rowNum) throws java.sql.SQLException {
        OffsetDateTime finished = rs.getObject("finished_at", OffsetDateTime.class);
        return new ImportRecord(
                rs.getObject("id", UUID.class),
                rs.getString("fingerprint"),
                rs.getString("filename"),
                rs.getString("source_format"),
                rs.getObject("source_year", Integer.class),
                rs.getString("source_zone"),
                rs.getString("status"),
                rs.getBytes("payload"),
                rs.getInt("accepted_count"),
                rs.getInt("ignored_count"),
                rs.getInt("malformed_count"),
                rs.getString("error_summary"),
                rs.getObject("created_at", OffsetDateTime.class).toInstant(),
                finished != null ? finished.toInstant() : null
        );
    }

    public record ImportRecord(
            UUID id, String fingerprint, String filename, String sourceFormat,
            Integer sourceYear, String sourceZone, String status, byte[] payload,
            int acceptedCount, int ignoredCount, int malformedCount,
            String errorSummary, Instant createdAt, Instant finishedAt
    ) {}

    public record StoredEvent(
            int position, Instant occurredAt, String host, String sourceIp,
            String account, String actor, String service, String kind
    ) {}
}