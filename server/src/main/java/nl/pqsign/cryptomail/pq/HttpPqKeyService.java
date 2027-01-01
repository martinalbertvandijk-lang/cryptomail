package nl.pqsign.cryptomail.pq;

import java.util.List;

/**
 * External PQ API implementation — DOCUMENTED STUB (brief phase 5 placeholder).
 *
 * Expected API (exact endpoints and payloads will be supplied by the external PQ API spec;
 * TODO until then — do not assume these are final):
 *   POST {PQ_API_BASE_URL}/v1/sign                 body {"algorithm":"ML-DSA-65","data_base64":...}
 *                                                  -> {"signature_base64":...,"key_id":...}
 *   POST {PQ_API_BASE_URL}/v1/kem/encapsulate      body {"algorithm":"ML-KEM-768+X25519",
 *                                                  "recipient_public_key":...}
 *                                                  -> {"kem_ciphertext":...,"ephemeral_public_key":...,
 *                                                      "nonce":...,"ciphertext":...}
 *   GET  {PQ_API_BASE_URL}/v1/keys                 -> {"keys":[{"key_id":...,"algorithm":...,
 *                                                      "public_key_base64":...,"fingerprint":...}]}
 * API key is sent in header PQ_API_KEY_HEADER (default X-API-Key) with value PQ_API_KEY.
 *
 * TODO(phase 5/8): connective timeouts, retries with backoff, circuit breaker, public-key cache,
 * user-friendly error mapping. Until the API spec arrives every operation fails closed with
 * PqUnavailableException so sending/releasing can never silently skip PQ protection.
 */
public class HttpPqKeyService implements PqKeyService {

    private final String baseUrl;
    private final String apiKey;
    private final String apiKeyHeader;

    public HttpPqKeyService(String baseUrl, String apiKey, String apiKeyHeader) {
        this.baseUrl = baseUrl;
        this.apiKey = apiKey;
        this.apiKeyHeader = apiKeyHeader;
    }

    private PqUnavailableException unavailable() {
        boolean configured = baseUrl != null && !baseUrl.isBlank() && apiKey != null && !apiKey.isBlank();
        return new PqUnavailableException(configured
            ? "PQ API call not implemented yet (endpoint spec pending) — failing closed"
            : "PQ API is not configured (PQ_API_BASE_URL/PQ_API_KEY missing) — failing closed");
    }

    @Override
    public byte[] sign(byte[] data) {
        throw unavailable();
    }

    @Override
    public List<PqPublicKey> publicKeys() {
        throw unavailable();
    }

    @Override
    public WrappedKey kemWrap(String clientPublicKeyBase64, byte[] plaintext) {
        throw unavailable();
    }
}
