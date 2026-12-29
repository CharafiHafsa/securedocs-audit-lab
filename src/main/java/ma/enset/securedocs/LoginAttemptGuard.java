package ma.enset.securedocs;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import org.springframework.stereotype.Component;

@Component
public class LoginAttemptGuard {

    private record Attempt(
        int count,
        long nextAllowed,
        long expiresAt
    ) {}

    private final Map<String, Attempt> attempts = new HashMap<>();
    private long nextCleanup = 0;

    public synchronized long check(String email, String address) {
        long now = Instant.now().getEpochSecond();

        if (now >= nextCleanup) {
            attempts.entrySet().removeIf(
                entry -> entry.getValue().expiresAt() <= now
            );
            nextCleanup = now + 60;
        }

        long waitSeconds = recordAttempt(
            "ip:" + address, 30, 60, now
        );

        if (waitSeconds > 0) {
            return waitSeconds;
        }

        return recordAttempt("account:" + email, 5, 900, now);
    }

    private long recordAttempt(
        String key, int threshold, int quietPeriod, long now
    ) {
        Attempt previous = attempts.get(key);

        if (previous != null && previous.expiresAt() <= now) {
            attempts.remove(key);
            previous = null;
        }

        if (previous != null && previous.nextAllowed() > now) {
            return previous.nextAllowed() - now;
        }

        if (previous == null && attempts.size() >= 10000) {
            return 60;
        }

        int count = previous == null
            ? 1
            : Math.min(previous.count() + 1, threshold + 4);

        long delay = count < threshold
            ? 0
            : Math.min(300L, 30L * (1L << (count - threshold)));

        attempts.put(key, new Attempt(
            count,
            now + delay,
            now + Math.max(quietPeriod, delay)
        ));

        return 0;
    }

    public synchronized void reset(String email) {
        attempts.remove("account:" + email);
    }
}