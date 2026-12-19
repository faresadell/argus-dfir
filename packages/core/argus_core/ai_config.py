"""Private per-deployment provider configuration. Only provider/model names are public."""
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from . import compat
from .errors import ValidationError

HOSTED = ("openai", "xai", "anthropic")
PROVIDERS = (*HOSTED, "local", "none")
CONTEXT = "ravnir/assistant/provider/v1"
NAME = re.compile(r"(?!(?:sk|xai)-)[a-zA-Z0-9_.:-]{1,96}", re.I)


@dataclass(frozen=True)
class Config:
    provider: str = "none"
    model: str = ""
    key: str = field(default="", repr=False)

    def public(self, box):
        return {"provider": self.provider, "model": self.model, "key_configured": bool(self.key),
                "encryption_available": box is not None}

    def validate(self):
        if self.provider not in PROVIDERS:
            raise ValidationError("unknown provider")
        if self.provider == "none":
            if self.model or self.key:
                raise ValidationError("disabling requires empty model and key")
        elif not NAME.fullmatch(self.model):
            raise ValidationError("use a short model identifier without a URL")
        elif self.provider == "local":
            if self.key:
                raise ValidationError("local inference does not accept a key")
        elif not re.fullmatch(r"[!-~]{8,4096}", self.key) or self.key in self.model:
            raise ValidationError("invalid provider credentials")
        return self


def load(directory, box):
    path = Path(directory) / "assistant.enc"
    try:
        fd = compat.os_open(path, os.O_RDONLY, nofollow=True)
    except FileNotFoundError:
        model = os.environ.get("RAVNIR_LOCAL_CHAT_MODEL", "")
        return Config("local", model) if NAME.fullmatch(model) else Config()
    except OSError:
        raise ValidationError("cannot read assistant configuration") from None
    try:
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(fd)
            if not compat.private_file_ok(st) or st.st_size > 16384:
                raise ValueError()
            raw = f.read(16385).decode("ascii")
        if raw == "disabled":
            return Config()
        if box is None:
            raise ValueError()
        return Config(**json.loads(box.open(CONTEXT, raw))).validate()
    except (OSError, TypeError, ValueError, ValidationError):
        raise ValidationError("assistant configuration unavailable, restore the encryption key or reset settings") from None


def save(directory, box, config):
    config.validate()
    if config.provider == "none":
        raw = "disabled"
    else:
        if box is None:
            raise ValidationError("configure the server secret box before enabling a model")
        raw = box.seal(CONTEXT, json.dumps({"provider": config.provider, "model": config.model, "key": config.key}))
    path = Path(directory) / "assistant.enc"
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=directory, prefix=".assistant-", delete=False) as f:
            tmp = Path(f.name)
            f.write(raw.encode("ascii"))
            f.flush()
            os.fsync(f.fileno())
        compat.restrict_to_user(tmp)
        os.replace(tmp, path)
    except OSError:
        raise ValidationError("assistant configuration could not be saved") from None
    finally:
        if tmp:
            tmp.unlink(missing_ok=True)
