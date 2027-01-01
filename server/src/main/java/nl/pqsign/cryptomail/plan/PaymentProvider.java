package nl.pqsign.cryptomail.plan;

import java.util.UUID;

/**
 * Payment is NOT implemented (brief section 8). Mollie/Stripe implementations are added later
 * when credentials are supplied. Until then plans are assigned manually by an admin via
 * {@link PlanService#assignPlan(UUID, String, boolean)} with override=true.
 */
public interface PaymentProvider {

    String providerId();

    /** TODO: create a checkout/payment link once a provider is configured. */
    default String createPaymentLink(UUID userId, String planCode) {
        throw new UnsupportedOperationException("payments not implemented");
    }
}
