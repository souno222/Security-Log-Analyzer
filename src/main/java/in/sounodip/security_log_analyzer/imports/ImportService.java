package in.sounodip.security_log_analyzer.imports;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.ZoneId;
import java.util.HexFormat;
import java.util.UUID;

@Service
public class ImportService {

    private final ImportRepository importRepository;
    private final ImportProcessor importProcessor;
    @Value("${app.import-mode:sync}")
    String importMode;


    public ImportService(ImportRepository importRepository, ImportProcessor importProcessor) {
        this.importRepository = importRepository;
        this.importProcessor = importProcessor;
    }

    public ImportSubmission submit(String filename, String sourceFormat, Integer year, String zone, byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            throw new IllegalArgumentException("Uploaded file must not be empty");
        }
        if (!"LINUX_AUTH".equals(sourceFormat) && !"WINDOWS_XML".equals(sourceFormat)) {
            throw new IllegalArgumentException("sourceFormat must be LINUX_AUTH or WINDOWS_XML");
        }

        String canonicalZone = null;
        if ("LINUX_AUTH".equals(sourceFormat)) {
            if (year == null || year < 1970 || year > 9999) {
                throw new IllegalArgumentException("year must be between 1970 and 9999 for LINUX_AUTH");
            }
            if (zone == null || zone.isBlank()) {
                throw new IllegalArgumentException("zone is required for LINUX_AUTH");
            }
            canonicalZone = ZoneId.of(zone).getId();
        }

        String fingerprint = computeFingerprint(sourceFormat, year, canonicalZone, bytes);
        UUID newId = UUID.randomUUID();
        var inserted = importRepository.insertPendingIfAbsent(
                newId, fingerprint, filename, sourceFormat, year, canonicalZone, bytes
        );

        boolean created = inserted.isPresent();
        var record = created
                ? importRepository.findById(newId).orElseThrow()
                : importRepository.findByFingerprint(fingerprint).orElseThrow();

        if ("PENDING".equals(record.status()) && !"redis".equalsIgnoreCase(importMode)) {
            record = importProcessor.process(record.id());
        }

        return new ImportSubmission(record, created);
    }

    private static String computeFingerprint(String format, Integer year, String zone, byte[] bytes) {
        String fileHash = sha256Hex(bytes);
        String combined = format + "\n"
                + (year != null ? year : "") + "\n"
                + (zone != null ? zone : "") + "\n"
                + fileHash;
        return sha256Hex(combined.getBytes(StandardCharsets.UTF_8));
    }

    private static String sha256Hex(byte[] input) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(input);
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public record ImportSubmission(ImportRepository.ImportRecord record, boolean created) {}
}