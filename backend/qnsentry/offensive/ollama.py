"""The planner model through Ollama (#108, docs 12.7): a local open model, fully self-hosted.

Nothing about the lab leaves the machine: the findings and step results go to an Ollama server
we run ourselves. Ollama's /api/chat is called with format "json", so the model answers with
JSON the planner can check, and temperature 0, so the same facts give the same plan.

Standard library only (urllib), like the exploit steps: no new dependency.
"""

import json
import urllib.error
import urllib.request

from qnsentry.offensive.planner import PlannerModelError


class OllamaModel:
    def __init__(self, url: str, model: str, *, timeout: float = 120.0):
        self.url = url.rstrip("/") + "/api/chat"
        self.model = model
        self.timeout = timeout
        self.name = f"ollama:{model}"

    def __call__(self, system: str, user: str) -> str:
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "stream": False,
            "format": "json",
            "options": {"temperature": 0},
        }
        request = urllib.request.Request(
            self.url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                data = json.load(response)
        except urllib.error.HTTPError as error:
            # Ollama says why (e.g. the model is not pulled); keep it short for the audit log
            reason = error.read().decode(errors="replace")[:200]
            raise PlannerModelError(f"Ollama answered HTTP {error.code}: {reason}") from error
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise PlannerModelError(f"Ollama at {self.url} could not be reached: {error}") from error
        except json.JSONDecodeError as error:
            raise PlannerModelError("Ollama's response is not JSON") from error
        message = data.get("message") if isinstance(data, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str):
            raise PlannerModelError("Ollama's response has no message")
        return content
