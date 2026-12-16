
package com.securegate.securegate_backend;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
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

import java.util.List;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class RedisTokenBucketFilter implements GlobalFilter {

    private static final Logger logger =
            LoggerFactory.getLogger(RedisTokenBucketFilter.class);

    private final ReactiveStringRedisTemplate redisTemplate;

    private final int capacity;
    private final double refillRate;
    private final int bucketTtl;
    private final int violationThreshold;
    private final int monitoringWindow;
    private final int blockDuration;
    private final int maxEvents;
    private final String mode;

    private static final String LUA_SCRIPT = """
            local capacity = tonumber(ARGV[1])
            local refill_rate = tonumber(ARGV[2])
            local now = tonumber(ARGV[3])
            local bucket_ttl = tonumber(ARGV[4])
            local monitoring_window = tonumber(ARGV[5])
            local violation_threshold = tonumber(ARGV[6])
            local block_duration = tonumber(ARGV[7])
            local client_ip = ARGV[8]
            local max_events = tonumber(ARGV[9])
            local security_enabled = ARGV[10] == 'true'
            redis.call('HINCRBY', KEYS[5], 'total_requests', 1)

            -- Check existing block
            local block_ttl = -2
            
            if security_enabled then
                block_ttl = redis.call('PTTL', KEYS[3])
            end

            if block_ttl == -1 then
                redis.call('EXPIRE', KEYS[3], block_duration)
                block_ttl = block_duration * 1000
            end

            if block_ttl >= 0 then
                local retry = math.max(1,
                    math.ceil(block_ttl / 1000))

                redis.call('HINCRBY', KEYS[5], 'blocked_requests', 1)
            
                return {0, 0, retry, 0, 2}
            end

            -- Read Token Bucket state
            local state = redis.call('HMGET', KEYS[1],
                'tokens', 'timestamp')

            local tokens = tonumber(state[1])
            local last_time = tonumber(state[2])

            if tokens == nil then
                tokens = capacity
                last_time = now
            end

            -- Refill tokens
            local elapsed = math.max(0,
                (now - last_time) / 1000)

            tokens = math.min(capacity,
                tokens + (elapsed * refill_rate))

            local allowed = 0

            if tokens >= 1 then
                tokens = tokens - 1
                allowed = 1
            end

            -- Save bucket state
            redis.call('HSET', KEYS[1],
                'tokens', tokens,
                'timestamp', now)

            redis.call('EXPIRE', KEYS[1], bucket_ttl)

            local remaining = math.floor(tokens)
            local retry_after = 0
            local violations = 0

            -- Monitor rejected requests
            if allowed == 0 then

                retry_after =
                    math.ceil((1 - tokens) / refill_rate)

                if not security_enabled then
                    redis.call('HINCRBY', KEYS[5],
                        'rate_limited_requests', 1)
            
                    return {
                        0, remaining, retry_after, 0, 0
                    }
                end
                violations = redis.call('INCR', KEYS[2])

                if violations == 1 then
                    redis.call('EXPIRE', KEYS[2],
                        monitoring_window)
                end

                -- Automatically block suspicious clients
                if violations >= violation_threshold then

                    redis.call('SET', KEYS[3], '1',
                        'EX', block_duration)
                        local event = cjson.encode({
                            eventType = 'CLIENT_BLOCKED',
                            clientIp = client_ip,
                            timestamp = now,
                            violations = violations,
                            blockDuration = block_duration,
                            monitoringWindow = monitoring_window,
                            severity = 'WARNING'
                        })
            
                        redis.call('LPUSH', KEYS[4], event)
            
                        redis.call('LTRIM', KEYS[4],
                            0, max_events - 1)

                    redis.call('HINCRBY', KEYS[5], 'blocked_requests', 1)
            
                    return {
                        0, 0, block_duration, violations, 1
                    }
                end
            end

            if allowed == 1 then
                redis.call('HINCRBY', KEYS[5], 'allowed_requests', 1)
            else
                redis.call('HINCRBY', KEYS[5], 'rate_limited_requests', 1)
            end
            
            return {
                allowed, remaining, retry_after, violations, 0
            }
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
            int monitoringWindow,

            @Value("${securegate.security.block-duration}")
            int blockDuration,

            @Value("${securegate.security.max-events}")
            int maxEvents,

            @Value("${securegate.mode}")
            String mode) {

        if (!List.of("off", "token-bucket", "full")
                .contains(mode)) {
            throw new IllegalArgumentException(
                    "Invalid SecureGate mode");
        }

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

        if (blockDuration < monitoringWindow) {

            throw new IllegalArgumentException(
                    "Block duration must be at least the monitoring window");
        }

        if (maxEvents < 1) {
            throw new IllegalArgumentException(
                    "Invalid security event limit");
        }

        this.redisTemplate = redisTemplate;
        this.capacity = capacity;
        this.refillRate = refillRate;
        this.bucketTtl = bucketTtl;
        this.violationThreshold = violationThreshold;
        this.monitoringWindow = monitoringWindow;
        this.maxEvents = maxEvents;
        this.blockDuration = blockDuration;
        this.mode=mode;
    }

    @Override
    public Mono<Void> filter(
            ServerWebExchange exchange,
            GatewayFilterChain chain) {
        if ("off".equals(mode)) {
            return chain.filter(exchange);
        }

        String clientIp = exchange.getRequest()
                .getRemoteAddress() != null
                ? exchange.getRequest()
                .getRemoteAddress()
                .getAddress()
                .getHostAddress()
                : "unknown";

        String redisKey =
                "securegate:rate-limit:" + clientIp;

        String violationKey =
                "securegate:violations:" + clientIp;

        String blockKey =
                "securegate:blocked:" + clientIp;

        String eventKey = "securegate:security-events";

        String metricsKey = "securegate:metrics";

        long currentTime = System.currentTimeMillis();

        return redisTemplate.execute(
                tokenBucketScript,
                List.of(redisKey, violationKey, blockKey, eventKey, metricsKey),
                String.valueOf(capacity),
                String.valueOf(refillRate),
                String.valueOf(currentTime),
                String.valueOf(bucketTtl),
                String.valueOf(monitoringWindow),
                String.valueOf(violationThreshold),
                String.valueOf(blockDuration),
                clientIp,
                String.valueOf(maxEvents),
                String.valueOf("full".equals(mode))

        ).next().flatMap(result -> {

            long allowed =
                    ((Number) result.get(0)).longValue();

            long remaining =
                    ((Number) result.get(1)).longValue();

            long retryAfter =
                    ((Number) result.get(2)).longValue();

            long violations =
                    ((Number) result.get(3)).longValue();

            long blockStatus =
                    ((Number) result.get(4)).longValue();

            if (blockStatus == 1L) {

                logger.warn(
                        "SECURITY ALERT | Client temporarily blocked | IP={} | Violations={} | Duration={}s",
                        clientIp,
                        violations,
                        blockDuration
                );
            }

            if (blockStatus == 1L || blockStatus == 2L) {

                exchange.getResponse().getHeaders()
                        .set("X-SecureGate-Blocked", "true");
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
