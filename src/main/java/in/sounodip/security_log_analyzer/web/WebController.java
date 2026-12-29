package in.sounodip.security_log_analyzer.web;

import in.sounodip.security_log_analyzer.alert.AlertRepository;
import in.sounodip.security_log_analyzer.imports.ImportRepository;
import in.sounodip.security_log_analyzer.imports.ImportService;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.time.Instant;
import java.util.NoSuchElementException;
import java.util.UUID;

@Controller
public class WebController {

    private final ImportService importService;
    private final ImportRepository importRepository;
    private final AlertRepository alertRepository;

    public WebController(
            ImportService importService,
            ImportRepository importRepository,
            AlertRepository alertRepository) {
        this.importService = importService;
        this.importRepository = importRepository;
        this.alertRepository = alertRepository;
    }

    @GetMapping("/")
    public String home(Model model) {
        model.addAttribute("imports", importRepository.findRecent(15));
        return "index";
    }

    @PostMapping("/imports")
    public String uploadFromForm(
            @RequestParam("file") MultipartFile file,
            @RequestParam("sourceFormat") String sourceFormat,
            @RequestParam(value = "year", required = false) Integer year,
            @RequestParam(value = "zone", required = false) String zone
    ) throws IOException {
        String filename = file.getOriginalFilename() != null ? file.getOriginalFilename() : "upload";
        var submission = importService.submit(filename, sourceFormat, year, zone, file.getBytes());
        return "redirect:/imports/" + submission.record().id();
    }

    @GetMapping("/imports/{id}")
    public String importDetail(@PathVariable UUID id, Model model) {
        var record = importRepository.findById(id)
                .orElseThrow(() -> new NoSuchElementException("Import not found: " + id));
        var events = importRepository.findEventsByImportId(id, 100, 0);
        model.addAttribute("imp", record);
        model.addAttribute("events", events);
        return "import-detail";
    }

    @GetMapping("/alerts")
    public String alerts(
            @RequestParam(required = false) String severity,
            @RequestParam(required = false) String rule,
            @RequestParam(required = false) String from,
            @RequestParam(required = false) String to,
            Model model
    ) {
        Instant fromInstant = (from != null && !from.isBlank()) ? Instant.parse(from) : null;
        Instant toInstant = (to != null && !to.isBlank()) ? Instant.parse(to) : null;
        model.addAttribute("alerts", alertRepository.findAlerts(severity, rule, fromInstant, toInstant, 50, 0));
        model.addAttribute("severity", severity);
        model.addAttribute("rule", rule);
        model.addAttribute("from", from);
        model.addAttribute("to", to);
        return "alerts";
    }

    @GetMapping("/alerts/{id}")
    public String alertDetail(@PathVariable UUID id, Model model) {
        var detail = alertRepository.findAlertDetail(id)
                .orElseThrow(() -> new NoSuchElementException("Alert not found: " + id));
        model.addAttribute("alert", detail.alert());
        model.addAttribute("evidence", detail.evidence());
        model.addAttribute("attackUrl", attackUrlFor(detail.alert().attackTechnique()));
        model.addAttribute("nextAction", nextActionFor(detail.alert().rule()));
        return "alert-detail";
    }

    private static String attackUrlFor(String technique) {
        String path = technique.replace('.', '/');
        return "https://attack.mitre.org/techniques/" + path + "/";
    }

    private static String nextActionFor(String rule) {
        return switch (rule) {
            case "SUCCESS_AFTER_FAILURES" ->
                    "Verify this login immediately with the account owner or host administrator, and check for post-login lateral movement.";
            case "PASSWORD_SPRAYING" ->
                    "Check if any targeted accounts had subsequent logins from this source IP and consider blocking the source IP.";
            default ->
                    "Validate the activity with the account owner or host administrator and review subsequent logons.";
        };
    }
}
