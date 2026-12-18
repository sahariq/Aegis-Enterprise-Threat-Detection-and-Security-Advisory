import logging
import time

from fastapi import Request

from backend.core.logs import get_audit_logger, get_error_logger, log_with_extra


async def audit_requests(request: Request, call_next):
    started = time.perf_counter()
    status = 500
    try:
        response = await call_next(request)
        status = response.status_code
        return response
    except Exception:
        get_error_logger().exception("Request failed: %s %s", request.method, request.url.path)
        raise
    finally:
        log_with_extra(
            get_audit_logger(),
            logging.ERROR if status == 500 else logging.INFO,
            f"{request.method} {request.url.path} {status}",
            method=request.method,
            path=request.url.path,
            query_params=dict(request.query_params),
            status_code=status,
            duration_ms=(time.perf_counter() - started) * 1000,
            client_ip=request.client.host if request.client else "unknown",
        )
