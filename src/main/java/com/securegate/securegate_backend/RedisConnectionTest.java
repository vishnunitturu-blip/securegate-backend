package com.securegate.securegate_backend;

import org.springframework.boot.CommandLineRunner;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

    @Component
    public class RedisConnectionTest implements CommandLineRunner {

        private final StringRedisTemplate redisTemplate;

        public RedisConnectionTest(StringRedisTemplate redisTemplate) {
            this.redisTemplate = redisTemplate;
        }

        @Override
        public void run(String... args) {
            try {
                String response = redisTemplate.getConnectionFactory()
                        .getConnection()
                        .ping();

                System.out.println("================================");
                System.out.println("Redis Connection: " + response);
                System.out.println("SecureGate Redis connection successful!");
                System.out.println("================================");

            } catch (Exception e) {
                System.out.println("Redis connection failed!");
                System.out.println(e.getMessage());
            }
        }
    }
