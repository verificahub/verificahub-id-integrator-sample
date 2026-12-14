"""Build a single-use encrypted Verificahub ID authorization URL on your server."""
import json
import os
import re
import secrets
import time
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, build_opener

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from jwcrypto import jwe, jwk, jws
from jwcrypto.common import base64url_encode


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def authorize(client_id, secret, callback, phone=None):
    issuer = os.getenv("ID_API_URL", "https://id-api.verificahub.ru").rstrip("/")
    hosted = os.getenv("ID_WEB_URL", "https://id.verificahub.ru").rstrip("/")
    if not client_id or not secret:
        raise ValueError("Missing client credentials")
    if phone and not re.fullmatch(r"\+7[0-9]{10}", phone):
        raise ValueError("Invalid EXPECTED_PHONE")

    with build_opener(NoRedirect).open(issuer + "/.well-known/jwks.json", timeout=5) as response:
        keys = json.load(response)["keys"]
    public = next((k for k in keys if k.get("use") == "enc" and k.get("kty") == "RSA"
                   and k.get("alg") == "RSA-OAEP-256" and k.get("kid")), None)
    if not public:
        raise RuntimeError("No encryption key in JWKS")

    now = int(time.time())
    state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    claims = dict(client_id=client_id, iss=client_id, aud=issuer, iat=now, exp=now + 120,
                  jti=secrets.token_urlsafe(24), redirect_uri=callback, state=state, nonce=nonce)
    if phone:
        claims["phone"] = phone

    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=client_id.encode(),
               info=b"verificahub-id/authorize/v1").derive(secret.encode())
    signed = jws.JWS(json.dumps(claims).encode())
    signed.add_signature(jwk.JWK(kty="oct", k=base64url_encode(key)),
                         protected={"alg": "HS256", "typ": "oauth-authz-req+jwt"})
    encrypted = jwe.JWE(signed.serialize(compact=True).encode(), protected={
        "alg": "RSA-OAEP-256", "enc": "A256GCM", "cty": "JWT", "kid": public["kid"]})
    encrypted.add_recipient(jwk.JWK(**public))
    query = urlencode(dict(client_id=client_id, request=encrypted.serialize(compact=True)))
    return hosted + "/authorize?" + query, {"state": state, "nonce": nonce, "phone": phone}


if __name__ == "__main__":
    url, attempt = authorize(os.environ["CLIENT_ID"], os.environ["CLIENT_SECRET"],
                             os.environ["BASE_URL"].rstrip("/") + "/callback", os.getenv("EXPECTED_PHONE"))
    # In an application, save attempt in the browser's server-side session before redirecting.
    print(url)
