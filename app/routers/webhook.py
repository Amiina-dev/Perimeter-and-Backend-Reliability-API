"""Stateless webhook HMAC verification endpoint: /v1/webhook/verify."""

from __future__ import annotations

from fastapi import APIRouter, Request

from app.schemas.common import APIResponse, STANDARD_ERRORS, error_responses
from app.schemas.webhook import WebhookVerifyData, WebhookVerifyRequest
from app.services.webhook_verify import verify_webhook_signature

router = APIRouter(prefix="/v1/webhook", tags=["Webhook Verification"])


@router.post(
    "/verify",
    operation_id="verifyWebhook",
    response_model=APIResponse[WebhookVerifyData],
    responses=error_responses(*STANDARD_ERRORS),
    summary="Verify webhook HMAC signatures (hmac-sha256, hmac-sha512, stripe, github) in constant time",
)
async def webhook_verify_endpoint(
    body: WebhookVerifyRequest,
    request: Request,
) -> APIResponse[WebhookVerifyData]:
    request_id = getattr(request.state, "request_id", "-")
    result = verify_webhook_signature(body)
    return APIResponse[WebhookVerifyData](
        request_id=request_id,
        cached=False,
        cache_ttl_seconds=0,
        data=result.data,
        warnings=result.warnings,
    )
