package nl.pqsign.cryptomail.ratelimit;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Rate limiting with counters in PostgreSQL (brief sections 3/7): works across Cloud Run
 *  instances because no state lives in memory. Fixed windows; bucket keys never contain
 *  plaintext addresses — use IP or HMAC buckets. */
@Service
public class RateLimitService {

    public record Result(boolean allowed, long counter) {}

    private final JdbcTemplate jdbc;

    public RateLimitService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Transactional
    public Result tryAcquire(String bucket, int limit, ChronoUnit window) {
        java.sql.Timestamp windowStart = java.sql.Timestamp.from(Instant.now().truncatedTo(window));
        jdbc.update("INSERT INTO rate_limit_counters (bucket, window_start, counter) VALUES (?,?,1) "
                + "ON CONFLICT (bucket, window_start) DO UPDATE SET counter = rate_limit_counters.counter + 1",
            bucket, windowStart);
        Integer counter = jdbc.queryForObject(
            "SELECT counter FROM rate_limit_counters WHERE bucket = ? AND window_start = ?",
            Integer.class, bucket, windowStart);
        long value = counter != null ? counter : 0;
        return new Result(value <= limit, value);
    }
}
