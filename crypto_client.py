import os, base64, time
import hvac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class EnvelopeCryptoClient:
    def __init__(self, vault_url=None, token="root", key_name="marketplace-kek", use_cache=True):
        if vault_url is None:
            vault_url = "http://" + "127.0.0.1:8200"
        self.client = hvac.Client(url=vault_url, token=token)
        self.key_name = key_name
        self.use_cache = use_cache
        self._dek_cache = {}
        self.kms_calls = 0

    def _wrap_dek(self, dek: bytes) -> str:
        self.kms_calls += 1
        res = self.client.secrets.transit.encrypt_data(
            name=self.key_name,
            plaintext=base64.b64encode(dek).decode()
        )
        return res["data"]["ciphertext"]

    def _unwrap_dek(self, wrapped_dek: str) -> bytes:
        now = time.time()
        if self.use_cache and wrapped_dek in self._dek_cache:
            dek, exp = self._dek_cache[wrapped_dek]
            if now < exp:
                return dek
        self.kms_calls += 1
        res = self.client.secrets.transit.decrypt_data(
            name=self.key_name,
            ciphertext=wrapped_dek
        )
        dek = base64.b64decode(res["data"]["plaintext"])
        if self.use_cache:
            self._dek_cache[wrapped_dek] = (dek, now + 60)
        return dek

    def encrypt_pii(self, plaintext: str, tenant_id: str, order_id: str, key_version: int = 1) -> dict:
        dek = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(12)
        aad = f"{tenant_id}|{order_id}|v{key_version}".encode()
        ct = AESGCM(dek).encrypt(nonce, plaintext.encode(), aad)
        wrapped_dek = self._wrap_dek(dek)
        return {
            "ciphertext": base64.b64encode(ct).decode(),
            "wrapped_dek": wrapped_dek,
            "nonce": base64.b64encode(nonce).decode(),
            "key_version": key_version,
        }

    def decrypt_pii(self, record: dict, tenant_id: str, order_id: str) -> str:
        dek = self._unwrap_dek(record["wrapped_dek"])
        aad = f"{tenant_id}|{order_id}|v{record['key_version']}".encode()
        ct = base64.b64decode(record["ciphertext"])
        nonce = base64.b64decode(record["nonce"])
        return AESGCM(dek).decrypt(nonce, ct, aad).decode()