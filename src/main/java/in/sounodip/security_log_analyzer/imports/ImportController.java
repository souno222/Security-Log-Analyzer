package in.sounodip.security_log_analyzer.imports;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.time.Instant;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.UUID;

@RestController
@RequestMapping("/api/imports")
public class ImportController {

    private final ImportService importService;
    private final ImportRepository importRepository;

    public ImportController(ImportService importService, ImportRepository importRepository) {
        this.importService = importService;
        this.importRepository = importRepository;
    }

    @PostMapping
    public ResponseEntity<ImportResponse> upload(
            @RequestParam("file") MultipartFile file,
            @RequestParam("sourceFormat") String sourceFormat,
            @RequestParam(value = "year", required = false) Integer year,
            @RequestParam(value = "zone", required = false) String zone
    ) throws IOException {
        String filename = file.getOriginalFilename() != null ? file.getOriginalFilename() : "upload";
        var submission = importService.submit(filename, sourceFormat, year, zone, file.getBytes());
        var record = submission.record();
        if ("PENDING".equals(record.status())) {
            return ResponseEntity.accepted()
                    .header("Location", "/api/imports/" + record.id())
                    .body(ImportResponse.from(record));
        }
        HttpStatus status = submission.created() ? HttpStatus.CREATED : HttpStatus.OK;
        return ResponseEntity.status(status).body(ImportResponse.from(record));
    }

    @GetMapping("/{id}")
    public ImportResponse getImport(@PathVariable UUID id) {
        var record = importRepository.findById(id)
                .orElseThrow(() -> new NoSuchElementException("Import not found: " + id));
        return ImportResponse.from(record);
    }

    @GetMapping("/{id}/events")
    public List<ImportRepository.StoredEvent> getEvents(
            @PathVariable UUID id,
            @RequestParam(defaultValue = "50") int limit,
            @RequestParam(defaultValue = "0") int offset
    ) {
        importRepository.findById(id)
                .orElseThrow(() -> new NoSuchElementException("Import not found: " + id));
        int safeLimit = Math.clamp(limit, 1, 200);
        int safeOffset = Math.max(offset, 0);
        return importRepository.findEventsByImportId(id, safeLimit, safeOffset);
    }

    public record ImportResponse(
            UUID id, String filename, String sourceFormat, String status,
            int acceptedCount, int ignoredCount, int malformedCount,
            String errorSummary, Instant createdAt, Instant finishedAt
    ) {
        static ImportResponse from(ImportRepository.ImportRecord r) {
            return new ImportResponse(
                    r.id(), r.filename(), r.sourceFormat(), r.status(),
                    r.acceptedCount(), r.ignoredCount(), r.malformedCount(),
                    r.errorSummary(), r.createdAt(), r.finishedAt()
            );
        }
    }
}