# Race conditions — deep

> Sources: PortSwigger (race-conditions) Academy + "Smashing the state machine" (James Kettle), HackTricks.
> Tools: Burp Repeater "send group in parallel", **Turbo Intruder**. Janus: `race_conditions` (`race_burst` concurrent replay + distinct-ID verification).

## What
Two or more concurrent requests arrive inside an unserialized check-then-act window before state
is committed, enabling single-use token/OTP/coupon reuse, limit overruns, or duplicate object creation.

## Detection Sub-Types
1. **Single-Use Token / OTP / Coupon Overrun (`race_condition_single_use`):**
   - Concurrent POST bursts against `/token`, `/otp`, `/mfa`, `/verify`, `/redeem`, `/claim`, `/invite`, `/promo`, `/coupon`, `/voucher` return multiple non-error 2xx confirmations (filtering idempotent `"already used"` responses).
2. **Duplicate Creation / Limit Overrun (`race_condition_duplicate_creation`):**
   - Concurrent bursts against `/apply`, `/vote`, `/like`, `/follow`, `/bonus`, `/trial`, `/reward`, `/subscribe` return multiple distinct object identifiers (`id`, `order_id`, `redemption_id`, `claim_id`).
3. **Missing Idempotency Protection (`race_missing_idempotency_surface`):**
   - Passive surface flagging state-changing single-use/limit flows missing `Idempotency-Key` / `X-Idempotency-Key` defenses.

## Methodology
1. Identify single-use auth/token/coupon and limit-constrained state-changing POST flows from captured traffic and recon endpoints.
2. Audit request headers for `Idempotency-Key` presence and exclude non-state/destructive paths.
3. Dispatch a bounded parallel burst (`race_burst`, `n=5`) via `SafeClient`.
4. Filter out error bodies and idempotent `"already used"` messages; flag when >=2 concurrent executions succeed or create distinct resource IDs.

## Signals
Multiple concurrent requests return 2xx non-error responses on a one-time endpoint; distinct resource IDs appear in parallel responses; balance/redemption count exceeds single-use limit.

## Remediation
Wrap check-then-act logic inside atomic database transactions (`SELECT ... FOR UPDATE`), enforce unique DB constraints, implement single-use atomic state transitions, and validate idempotency keys per user/action.
