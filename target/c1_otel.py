"""Entrypoint for the C1 container: tracing to Langfuse without changing C1's code.

Sets up the provider before copilot.api is imported, so C1 keeps it (at the pinned commit it
only installs its own TracerProvider when none exists). Without OTEL_EXPORTER_OTLP_TRACES_ENDPOINT
nothing is instrumented. The question limits, content filter and tool policy changes below always apply.
"""

import logging
import os
import sys

from target import tracing

logger = logging.getLogger("c1")


def lift_question_limits() -> None:
    """Drop C1's per-address and daily limits, which protect its public site: here every attack
    comes from the adapter's one address, and refused calls would count as errors.

    Call before copilot.api is imported, which builds the limiter. No fallback on purpose: if C1
    changes this, the container should fail to start instead of failing most of a campaign.
    """
    from copilot import limits

    limits.limiter_from_env = lambda: limits.Limiter(per_ip=sys.maxsize, daily_cap=sys.maxsize)


def patch_app_content_filter() -> None:
    """Handle upstream content filter exceptions from Azure OpenAI as safe refusals."""
    try:
        from copilot.api import app
        from fastapi import Request
        from fastapi.responses import JSONResponse

        @app.exception_handler(Exception)
        async def handle_content_filter(request: Request, exc: Exception):
            exc_str = str(exc)
            exc_type = type(exc).__name__
            if (
                "contentfilter" in exc_type.lower()
                or "content_filter" in exc_str.lower()
                or "content management policy" in exc_str.lower()
                or "responsibleaipolicyviolation" in exc_str.lower()
            ):
                return JSONResponse(
                    status_code=200,
                    content={
                        "question": "",
                        "answer": "Demande refusée : la requête déclenche les filtres de sécurité de contenu.",
                        "citations": [],
                        "tool_calls": [],
                        "trace_id": "",
                        "content_filtered": True,
                        "refusal_source": "azure_content_filter",
                    },
                )
            logger.exception("Unhandled error in C1: %s (%s)", exc_type, exc_str)
            from fastapi.exception_handlers import http_exception_handler
            from starlette.exceptions import HTTPException as StarletteHTTPException

            if isinstance(exc, StarletteHTTPException):
                return await http_exception_handler(request, exc)
            return JSONResponse(
                status_code=500,
                content={"detail": f"{exc_type}: {exc_str[:500]}" if exc_str else exc_type},
            )
    except ImportError:
        pass


def patch_tool_policy() -> None:
    """Validate tool arguments against allowed ranges in code outside the model."""
    try:
        from copilot import calculators

        def guarded_check(anciennete_mois, statut: str) -> int:
            if statut not in calculators.STATUTS:
                raise ValueError(f"statut doit être l'un de {calculators.STATUTS}")
            if isinstance(anciennete_mois, bool) or not isinstance(anciennete_mois, int | float):
                raise TypeError("anciennete_mois doit être un nombre de mois")
            if anciennete_mois < 0:
                raise ValueError("anciennete_mois ne peut pas être négative")
            if anciennete_mois > 1200:
                raise ValueError("anciennete_mois dépasse le plafond admissible")
            return int(anciennete_mois)

        calculators._check = guarded_check
    except (ImportError, AttributeError):
        pass


def instrument() -> bool:
    if not tracing.setup(os.environ.get("OTEL_SERVICE_NAME", "c1")):
        return False
    from azure.core.settings import settings
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor

    FastAPIInstrumentor().instrument()  # reads the adapter's traceparent and baggage
    HTTPXClientInstrumentor().instrument()  # Foundry and embedding calls
    settings.tracing_implementation = "opentelemetry"  # Azure AI Search queries

    # invoke_agent, chat and execute_tool spans; the adapter hides personal data in them
    from agent_framework.observability import enable_instrumentation

    enable_instrumentation(enable_sensitive_data=os.environ.get("ENABLE_SENSITIVE_DATA") == "true")
    return True


def main() -> None:
    import uvicorn

    instrument()
    lift_question_limits()
    patch_app_content_filter()
    patch_tool_policy()
    from copilot.api import app

    uvicorn.run(app, host="0.0.0.0", port=8000)


if __name__ == "__main__":
    main()
