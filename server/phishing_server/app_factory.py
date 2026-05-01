import uuid
from flask import Flask, jsonify, request
from flask_cors import CORS

from .config import (
    cors_origins,
    message_cache_db_password,
    message_cache_db_path,
    message_cache_max_entries,
)
from .api.dto import CheckMessageRequest, AnalysisResult, ServerStatusResponse
from .engine.analyzer import MessageAnalyzer
from .engine.message_cache import MessageCache
from .engine.scorer import RiskScorer
from .scanners.word import WordScanner
from .scanners.link import LinkScanner
from .scanners.text_classifier import TextClassifierScanner
from .utils.logger import get_logger

def create_app() -> Flask:
    app = Flask(__name__)
    CORS(app, origins=cors_origins())
    log = get_logger(__name__)

    scorer = RiskScorer()
    scanners = [WordScanner(), LinkScanner(), TextClassifierScanner()]
    cache = MessageCache(
        db_path=message_cache_db_path(),
        max_entries=message_cache_max_entries(),
        db_password=message_cache_db_password(),
    )
    analyzer = MessageAnalyzer(scanners=scanners, risk_scorer=scorer, message_cache=cache)

    @app.get("/server-status")
    def server_status():
        log.info("request_started route=/server-status")
        out = jsonify(ServerStatusResponse().to_dict()), 200
        log.info("request_completed route=/server-status status=200")
        return out

    @app.post("/check-msg")
    def check_msg():
        request_id = str(uuid.uuid4())
        log.info("request_started route=/check-msg request_id=%s", request_id)
        try:
            payload = request.get_json(silent=True)
            if payload is None:
                raise ValueError("Request body must be valid JSON.")
            req_obj = CheckMessageRequest.from_dict(payload)
            req_obj.validate()
            result = analyzer.analyze(req_obj)
            resp = result.to_dict()
            resp["request_id"] = request_id
            log.info(
                "request_completed route=/check-msg request_id=%s status=200 result_status=%s score=%s",
                request_id,
                result.status.value,
                result.score,
            )
            return jsonify(resp), 200
        except ValueError as e:
            log.warning("validation_error route=/check-msg request_id=%s", request_id)
            result = AnalysisResult.error(explanation=str(e), details=[])
            resp = result.to_dict()
            resp["request_id"] = request_id
            return jsonify(resp), 400
        except Exception as e:
            log.error("internal_error route=/check-msg request_id=%s error_type=%s", request_id, type(e).__name__)
            result = AnalysisResult.error(
                explanation="Internal server error.",
                details=[repr(e)],
            )
            resp = result.to_dict()
            resp["request_id"] = request_id
            return jsonify(resp), 500

    return app
