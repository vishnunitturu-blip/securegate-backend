package com.securegate.securegate_backend;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
import org.springframework.beans.factory.annotation.Value;
import java.util.List;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class RedisTokenBucketFilter implements GlobalFilter {

    private static final Logger logger =
            LoggerFactory.getLogger(RedisTokenBucketFilter.class);

    private final int violationThreshold;
    private final int monitoringWindow;

    private final ReactiveStringRedisTemplate redisTemplate;

    private final int capacity;
    private final double refillRate;
    private final int bucketTtl;

    private static final String LUA_SCRIPT = """
    local capacity = tonumber(ARGV[1])
    local refill_rate = tonumber(ARGV[2])
    local now = tonumber(ARGV[3])
    local bucket_ttl = tonumber(ARGV[4])
    local monitoring_window = tonumber(ARGV[5])

    local state = redis.call('HMGET', KEYS[1],
        'tokens', 'timestamp')

    local tokens = tonumber(state[1])
    local last_time = tonumber(state[2])

    if tokens == nil then
        tokens = capacity
        last_time = now
    end

    local elapsed = math.max(0, (now - last_time) / 1000)

    tokens = math.min(capacity,
        tokens + (elapsed * refill_rate))

    local allowed = 0

    if tokens >= 1 then
        tokens = tokens - 1
        allowed = 1
    end

    redis.call('HSET', KEYS[1],
        'tokens', tokens,
        'timestamp', now)

    redis.call('EXPIRE', KEYS[1], bucket_ttl)

    local remaining = math.floor(tokens)
    local retry_after = 0
    local violations = 0

    if allowed == 0 then
        retry_after = math.ceil((1 - tokens) / refill_rate)

        violations = redis.call('INCR', KEYS[2])

        if violations == 1 then
            redis.call('EXPIRE', KEYS[2], monitoring_window)
        end
    end

    return {allowed, remaining, retry_after, violations}
    """;

    private final RedisScript<List> tokenBucketScript =
            RedisScript.of(LUA_SCRIPT, List.class);

    public RedisTokenBucketFilter(
            ReactiveStringRedisTemplate redisTemplate,
            @Value("${securegate.rate-limit.capacity}")
            int capacity,
            @Value("${securegate.rate-limit.refill-rate}")
            double refillRate,
            @Value("${securegate.rate-limit.bucket-ttl}")
            int bucketTtl,
            @Value("${securegate.security.violation-threshold}")
            int violationThreshold,
            @Value("${securegate.security.monitoring-window}")
            int monitoringWindow) {

        if (capacity < 1
                || !Double.isFinite(refillRate)
                || refillRate <= 0
                || bucketTtl < Math.ceil(capacity / refillRate)) {
            throw new IllegalArgumentException(
                    "Invalid rate-limiting configuration");
        }

        if (violationThreshold < 1 || monitoringWindow < 1) {
            throw new IllegalArgumentException(
                    "Invalid security configuration");
        }

        this.redisTemplate = redisTemplate;
        this.capacity = capacity;
        this.refillRate = refillRate;
        this.bucketTtl = bucketTtl;
        this.violationThreshold = violationThreshold;
        this.monitoringWindow = monitoringWindow;
    }

    @Override
    public Mono<Void> filter(
            ServerWebExchange exchange,
            GatewayFilterChain chain) {

        String clientIp = exchange.getRequest()
                .getRemoteAddress() != null
                ? exchange.getRequest()
                .getRemoteAddress()
                .getAddress()
                .getHostAddress()
                : "unknown";

        String redisKey = "securegate:rate-limit:" + clientIp;
        String violationKey = "securegate:violations:" + clientIp;

        long currentTime = System.currentTimeMillis();

        return redisTemplate.execute(
                tokenBucketScript,
                List.of(redisKey, violationKey),
                String.valueOf(capacity),
                String.valueOf(refillRate),
                String.valueOf(currentTime),
                String.valueOf(bucketTtl),
                String.valueOf(monitoringWindow)
        ).next().flatMap(result -> {

            long allowed = ((Number) result.get(0)).longValue();
            long remaining = ((Number) result.get(1)).longValue();
            long retryAfter = ((Number) result.get(2)).longValue();
            long violations = ((Number) result.get(3)).longValue();

            if (allowed == 0L && violations == violationThreshold) {
                logger.warn(
                        "SECURITY ALERT | Suspicious client detected | IP={} | Violations={} | Window={}s",
                        clientIp,
                        violations,
                        monitoringWindow
                );
            }

            exchange.getResponse().getHeaders()
                    .set("X-RateLimit-Limit",
                            String.valueOf(capacity));

            exchange.getResponse().getHeaders()
                    .set("X-RateLimit-Remaining",
                            String.valueOf(remaining));

            if (allowed == 1L) {
                return chain.filter(exchange);
            }

            exchange.getResponse().getHeaders()
                    .set("Retry-After",
                            String.valueOf(retryAfter));

            exchange.getResponse()
                    .setStatusCode(HttpStatus.TOO_MANY_REQUESTS);

            return exchange.getResponse().setComplete();
        });
    }
}
