
package com.securegate.securegate_backend;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/monitoring")
public class MonitoringController {

    private final ReactiveStringRedisTemplate redisTemplate;
    private final ObjectMapper objectMapper;
    private final String apiKey;

    public MonitoringController(
            ReactiveStringRedisTemplate redisTemplate,
            ObjectMapper objectMapper,
            @Value("${securegate.monitoring.api-key}")
            String apiKey) {

        this.redisTemplate = redisTemplate;
        this.objectMapper = objectMapper;
        this.apiKey = apiKey;
    }

    private boolean isAuthorized(String suppliedKey) {

        return !apiKey.isBlank()
                && suppliedKey != null
                && MessageDigest.isEqual(
                apiKey.getBytes(StandardCharsets.UTF_8),
                suppliedKey.getBytes(StandardCharsets.UTF_8)
        );
    }

    @GetMapping("/metrics")
    public Mono<ResponseEntity<Map<String, Long>>> getMetrics(
            @RequestHeader(
                    value = "X-Admin-Key",
                    required = false)
            String suppliedKey) {

        if (!isAuthorized(suppliedKey)) {
            return Mono.just(
                    ResponseEntity.status(HttpStatus.FORBIDDEN)
                            .cacheControl(CacheControl.noStore())
                            .build()
            );
        }

        return redisTemplate.<String, String>opsForHash()
                .entries("securegate:metrics")
                .collectMap(
                        entry -> entry.getKey(),
                        entry -> Long.parseLong(entry.getValue())
                )
                .map(metrics -> ResponseEntity.ok()
                        .cacheControl(CacheControl.noStore())
                        .body(Map.of(
                                "total_requests",
                                metrics.getOrDefault("total_requests", 0L),

                                "allowed_requests",
                                metrics.getOrDefault("allowed_requests", 0L),

                                "rate_limited_requests",
                                metrics.getOrDefault("rate_limited_requests", 0L),

                                "blocked_requests",
                                metrics.getOrDefault("blocked_requests", 0L)
                        ))
                );
    }

    @GetMapping("/events")
    public Mono<ResponseEntity<List<JsonNode>>> getEvents(
            @RequestHeader(
                    value = "X-Admin-Key",
                    required = false)
            String suppliedKey) {

        if (!isAuthorized(suppliedKey)) {
            return Mono.just(
                    ResponseEntity.status(HttpStatus.FORBIDDEN)
                            .cacheControl(CacheControl.noStore())
                            .build()
            );
        }

        return redisTemplate.opsForList()
                .range("securegate:security-events", 0, 49)
                .map(this::parseEvent)
                .collectList()
                .map(events -> ResponseEntity.ok()
                        .cacheControl(CacheControl.noStore())
                        .body(events));
    }

    private JsonNode parseEvent(String event) {

        try {
            return objectMapper.readTree(event);
        } catch (Exception e) {
            throw new IllegalStateException(
                    "Invalid stored security event", e);
        }
    }
}

