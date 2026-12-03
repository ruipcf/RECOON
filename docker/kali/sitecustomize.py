"""
Injected at Python startup via PYTHONPATH.
Filters out successful health-check GET /health 200 lines from werkzeug/flask access logs.
"""
import logging


class _HealthOKFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        # Drop: GET /health HTTP/1.x" 200
        if "GET /health" in msg and '"' in msg:
            # keep only non-200 responses (errors worth seeing)
            return " 200" not in msg
        return True


for _name in ("werkzeug", "gunicorn.access", "uvicorn.access", "flask.app"):
    logging.getLogger(_name).addFilter(_HealthOKFilter())
