package in.sounodip.security_log_analyzer.redis;

import in.sounodip.security_log_analyzer.imports.ImportProcessor;
import in.sounodip.security_log_analyzer.imports.ImportRepository;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.data.domain.Range;
import org.springframework.data.redis.connection.stream.*;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Component
@EnableScheduling
@ConditionalOnProperty(name="app.import-mode", havingValue = "redis")
public class RedisImportWorker {
    public static final String STREAM_KEY = "log-imports";
    public static final String GROUP_NAME = "analyzers";

    private static final Logger log = LoggerFactory.getLogger(RedisImportWorker.class);

    private final StringRedisTemplate redis;
    private final ImportRepository importRepository;
    private final ImportProcessor importProcessor;
    private final String consumerName = "worker-" + UUID.randomUUID();

    public RedisImportWorker(
            StringRedisTemplate redis,
            ImportRepository importRepository,
            ImportProcessor importProcessor
    ){
        this.redis = redis;
        this.importRepository = importRepository;
        this.importProcessor = importProcessor;
    }

    @PostConstruct
    void initGroup() {
        try {
            redis.execute((org.springframework.data.redis.core.RedisCallback<Object>) conn -> {
                conn.streamCommands().xGroupCreate(
                        STREAM_KEY.getBytes(), GROUP_NAME, ReadOffset.from("0-0"), true);
                return null;
            });
            log.info("Initialized Redis stream '{}' and group '{}'", STREAM_KEY, GROUP_NAME);
        } catch (Exception ex) {
            // BUSYGROUP means the group already exists—safe to ignore
            log.debug("Redis group initialization note: {}", ex.getMessage());
        }
    }

    @Scheduled(fixedDelay = 1000)
    public void dispatchPendingImports() {
        List<UUID> claimed = importRepository.claimDuePendingImports(20);
        for (UUID importId : claimed) {
            try {
                redis.opsForStream().add(
                        StreamRecords.string(Map.of("importId", importId.toString()))
                                .withStreamKey(STREAM_KEY));
            } catch (Exception ex) {
                log.warn("Failed to publish import {} to Redis; will retry after lease expires: {}",
                        importId, ex.getMessage());
            }
        }
    }

    @Scheduled(fixedDelay = 500)
    public void pollNewMessages() {
        try {
            @SuppressWarnings("unchecked")
            List<MapRecord<String, Object, Object>> messages = redis.opsForStream().read(
                    Consumer.from(GROUP_NAME, consumerName),
                    StreamReadOptions.empty().count(10).block(Duration.ofMillis(200)),
                    StreamOffset.create(STREAM_KEY, ReadOffset.lastConsumed())
            );
            if (messages != null) {
                for (var msg : messages) {
                    handleMessage(msg);
                }
            }
        } catch (Exception ex) {
            log.warn("Error polling Redis stream: {}", ex.getMessage());
        }
    }

    @Scheduled(fixedDelay = 15000)
    public void reclaimIdleMessages() {
        try {
            PendingMessages pending = redis.opsForStream().pending(
                    STREAM_KEY, GROUP_NAME, Range.unbounded(), 10);
            for (PendingMessage pm : pending) {
                if (pm.getElapsedTimeSinceLastDelivery().compareTo(Duration.ofSeconds(30)) >= 0) {
                    var claimed = redis.opsForStream().claim(
                            STREAM_KEY, GROUP_NAME, consumerName,
                            Duration.ofSeconds(30), pm.getId());
                    for (var msg : claimed) {
                        handleMessage(msg);
                    }
                }
            }
        } catch (Exception ex) {
            log.warn("Error reclaiming idle Redis messages: {}", ex.getMessage());
        }
    }

    private void handleMessage(MapRecord<String, Object, Object> msg) {
        Object rawId = msg.getValue().get("importId");
        if (rawId == null) {
            ackAndDelete(msg.getId());
            return;
        }
        try {
            UUID importId = UUID.fromString(rawId.toString());
            var result = importProcessor.process(importId);
            if (!"PENDING".equals(result.status())) {
                ackAndDelete(msg.getId());
            }
        } catch (Exception ex) {
            log.error("Failed processing stream message {}: {}", msg.getId(), ex.getMessage());
        }
    }

    protected void ackAndDelete(RecordId id) {
        redis.opsForStream().acknowledge(STREAM_KEY, GROUP_NAME, id);
        redis.opsForStream().delete(STREAM_KEY, id);
    }

}
