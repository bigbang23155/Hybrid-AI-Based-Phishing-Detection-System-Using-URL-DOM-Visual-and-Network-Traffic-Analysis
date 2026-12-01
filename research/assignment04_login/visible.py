"""Identify visible credential prompts without using source or class labels."""

import re
from vision import fold


def confirmed(words):
    text = fold(" ".join(r[0] for r in words))
    intent = bool(
        re.search(
            r"sign\s?in|log\s?in|log\s?on|connexion|anmelden|entrar|inicia.? sesi", text
        )
    )
    field = bool(
        re.search(
            r"password|passcode|username|user id|e.?mail|account number|contrasena|senha|mot de passe|one.time code",
            text,
        )
    )
    combined = bool(
        re.search("password|passcode", text)
        and re.search("e.?mail|username|user id", text)
    )
    sso = bool(re.search("continue with|sign in with", text))
    return (intent and (field or sso)) or combined
