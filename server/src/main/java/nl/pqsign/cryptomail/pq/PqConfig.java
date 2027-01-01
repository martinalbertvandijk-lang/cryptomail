package nl.pqsign.cryptomail.pq;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class PqConfig {

    @Bean
    PqKeyService pqKeyService(@Value("${app.pq.implementation:local}") String implementation,
            @Value("${app.pq.api-base-url:}") String baseUrl,
            @Value("${app.pq.api-key:}") String apiKey,
            @Value("${app.pq.api-key-header:X-API-Key}") String apiKeyHeader) {
        if ("http".equals(implementation)) {
            return new HttpPqKeyService(baseUrl, apiKey, apiKeyHeader);
        }
        return new LocalPqKeyService(); // default for dev and tests (brief section 6)
    }
}
