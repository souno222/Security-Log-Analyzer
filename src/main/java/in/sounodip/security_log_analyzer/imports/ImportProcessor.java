package in.sounodip.security_log_analyzer.imports;

import in.sounodip.security_log_analyzer.core.DetectionEngine;
import in.sounodip.security_log_analyzer.core.LinuxAuthParser;
import in.sounodip.security_log_analyzer.alert.AlertRepository;
import in.sounodip.security_log_analyzer.repository.ImportRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.time.ZoneId;
import java.util.UUID;

@Service
public class ImportProcessor {

    private final ImportRepository importRepository;
    private final AlertRepository alertRepository;
    private final TransactionTemplate transactionTemplate;
    private final LinuxAuthParser linuxParser = new LinuxAuthParser();
    private final DetectionEngine detectionEngine = new DetectionEngine();

    public ImportProcessor(
            ImportRepository importRepository,
            AlertRepository alertRepository,
            TransactionTemplate transactionTemplate) {
        this.importRepository = importRepository;
        this.alertRepository = alertRepository;
        this.transactionTemplate = transactionTemplate;
    }

    public ImportRepository.ImportRecord process(UUID importId) {
        var current = importRepository.findById(importId)
                .orElseThrow(() -> new IllegalArgumentException("Import not found: " + importId));

        if (!"PENDING".equals(current.status())) {
            return current;
        }

        // Parse & detect outside the DB transaction
        LinuxAuthParser.ParseResult parsed;
        try {
            if (!"LINUX_AUTH".equals(current.sourceFormat())) {
                throw new IllegalArgumentException("Unsupported format: " + current.sourceFormat());
            }
            String content = new String(current.payload(), StandardCharsets.UTF_8);
            parsed = linuxParser.parse(content, current.sourceYear(), ZoneId.of(current.sourceZone()));
        } catch (Exception ex) {
            transactionTemplate.executeWithoutResult(status -> {
                var locked = importRepository.lockById(importId).orElseThrow();
                if ("PENDING".equals(locked.status())) {
                    importRepository.markFailed(importId, ex.getMessage());
                }
            });
            return importRepository.findById(importId).orElseThrow();
        }

        var alerts = detectionEngine.detect(parsed.events());

        // Short atomic write transaction
        transactionTemplate.executeWithoutResult(status -> {
            var locked = importRepository.lockById(importId).orElseThrow();
            if (!"PENDING".equals(locked.status())) {
                return;
            }
            importRepository.insertEvents(importId, parsed.events());
            alertRepository.insertAlerts(importId, alerts);
            importRepository.markCompleted(
                    importId,
                    parsed.events().size(),
                    parsed.ignoredCount(),
                    parsed.malformedLines().size()
            );
        });

        return importRepository.findById(importId).orElseThrow();
    }
}