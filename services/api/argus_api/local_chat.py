"""Explicit provider destinations. No URL input, proxy, redirect handling, retries or raw errors."""
import http.client
import json

DESTINATIONS = {
    "openai": ("api.openai.com", "/v1/chat/completions"),
    "xai": ("api.x.ai", "/v1/chat/completions"),
    "anthropic": ("api.anthropic.com", "/v1/messages"),
}


class LocalChat:
    provider = "local"

    def __init__(self, model):
        self.model = model

    def connect(self):
        return http.client.HTTPConnection("127.0.0.1", 8080, timeout=8), "/v1/chat/completions"

    def headers(self):
        return {"Content-Type": "application/json"}

    def complete(self, messages, max_tokens, temperature):
        self.usage = {}
        conn, path = self.connect()
        try:
            data = dict(model=self.model, messages=messages, max_tokens=max_tokens, temperature=temperature, stream=False)
            if self.provider == "anthropic":
                data["system"] = messages[0]["content"]
                data["messages"] = messages[1:]
            conn.request("POST", path, body=json.dumps(data), headers=self.headers())
            res = conn.getresponse()
            if res.status != 200:
                raise ValueError("model unavailable")
            raw = res.read(16385)
            if len(raw) > 16384:
                raise ValueError("oversized model response")
            result = json.loads(raw)
            usage = result.get("usage") if isinstance(result, dict) else None
            if isinstance(usage, dict):
                for target, alt in (("input_tokens", "prompt_tokens"), ("output_tokens", "completion_tokens")):
                    value = usage.get(target, usage.get(alt))
                    if type(value) is int and 0 <= value <= 100_000_000:
                        self.usage[target] = value
            if self.provider == "anthropic":
                return result["content"][0]["text"]
            return result["choices"][0]["message"]["content"]
        except (http.client.HTTPException, OSError, KeyError, TypeError, IndexError, ValueError, RecursionError):
            raise ValueError("model response unavailable") from None
        finally:
            conn.close()


class HostedChat(LocalChat):
    def __init__(self, config):
        self.model = config.model
        self.provider = config.provider
        self._key = config.key

    def connect(self):
        host, path = DESTINATIONS[self.provider]
        return http.client.HTTPSConnection(host, timeout=12), path

    def headers(self):
        if self.provider == "anthropic":
            return {**super().headers(), "x-api-key": self._key, "anthropic-version": "2023-06-01"}
        return {**super().headers(), "Authorization": "Bearer " + self._key}


def adapter(config):
    if config.provider == "none":
        return None
    if config.provider == "local":
        return LocalChat(config.model)
    return HostedChat(config)
