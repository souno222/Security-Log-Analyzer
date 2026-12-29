package in.sounodip.security_log_analyzer.alert;

import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.UUID;

@RestController
@RequestMapping("/api/alerts")
public class AlertController {

    private final AlertRepository alertRepository;

    public AlertController(AlertRepository alertRepository) {
        this.alertRepository = alertRepository;
    }

    @GetMapping
    public List<AlertRepository.AlertSummary> listAlerts(
            @RequestParam(required = false) String severity,
            @RequestParam(required = false) String rule,
            @RequestParam(required = false) Instant from,
            @RequestParam(required = false) Instant to,
            @RequestParam(defaultValue = "20") int limit,
            @RequestParam(defaultValue = "0") int offset
    ) {
        int safeLimit = Math.clamp(limit, 1, 100);
        int safeOffset = Math.max(offset, 0);
        return alertRepository.findAlerts(severity, rule, from, to, safeLimit, safeOffset);
    }

    @GetMapping("/{id}")
    public AlertRepository.AlertDetail getAlert(@PathVariable UUID id) {
        return alertRepository.findAlertDetail(id)
                .orElseThrow(() -> new NoSuchElementException("Alert not found: " + id));
    }
}