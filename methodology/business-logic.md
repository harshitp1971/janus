# Multi-Step Business Logic & Workflow Bypass — deep

> Sources: OWASP WSTG-BUSL, PortSwigger Business Logic Academy. Tools: **httpx**. Janus: `checks/detectors/business_logic.py`.

## What
Workflow state transitions, negative quantities/prices/discounts, and tier/currency mismatches occur when servers trust client-supplied step flags or numeric business constraints without atomic validation.

## Where to look
- Checkout/order/onboarding/approval flows (`/step1`, `/step2`, `/checkout`, `/confirm`, `/cart`, `/redeem`, `/billing`).
- Numeric fields `amount`, `price`, `quantity`, `qty`, `discount`, `total`, `credits`, `tier`.

## Methodology
1. Inspect captured mutation flows for unvalidated numeric financial/quantity fields and multi-step sequences lacking signed workflow tokens.
2. Verify whether final confirmation endpoints (`/confirm`, `/complete`) succeed directly without prior workflow prerequisites using clean baseline comparison.
3. Test non-destructive negative quantity/amount boundary validation on JSON/form endpoints with negative control comparison.

## Signals
- Confirmation step returns 2xx without prior prerequisite state, or negative amount/quantity is echoed back as accepted without validation error.

## Fix
- Enforce server-side state machines per order/workflow session and validate all numeric bounds strictly server-side from canonical catalog prices.

