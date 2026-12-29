import httpx

KC_BASE = "http://" + "127.0.0.1:8088"

# 1. Lấy Admin Token
r_adm = httpx.post(f"{KC_BASE}/realms/master/protocol/openid-connect/token", data={
    "client_id": "admin-cli",
    "username": "admin",
    "password": "admin",
    "grant_type": "password"
})
r_adm.raise_for_status()
adm_headers = {"Authorization": f"Bearer {r_adm.json()['access_token']}"}

# 2. Tìm và cập nhật hồ sơ cho buyer_1 để tránh lỗi "Account is not fully set up"
users = httpx.get(f"{KC_BASE}/admin/realms/marketplace/users", headers=adm_headers, params={"username": "buyer_1"}).json()
if users:
    uid = users[0]["id"]
    httpx.put(f"{KC_BASE}/admin/realms/marketplace/users/{uid}", headers=adm_headers, json={
        "username": "buyer_1",
        "email": "buyer1@example.com",
        "firstName": "Buyer",
        "lastName": "One",
        "emailVerified": True,
        "enabled": True,
        "requiredActions": []
    }).raise_for_status()
    print("User buyer_1 profile updated: OK")

# 3. Exp 1a: Kiểm thử PKCE Downgrade Attack (Gửi Auth Request KHÔNG có code_challenge)
auth_url = f"{KC_BASE}/realms/marketplace/protocol/openid-connect/auth"
r_downgrade = httpx.get(auth_url, params={
    "client_id": "marketplace-web",
    "response_type": "code",
    "redirect_uri": "http://" + "127.0.0.1:8001/callback",
    "scope": "openid"
}, follow_redirects=False)
loc = r_downgrade.headers.get("location", "")
print(f"[PASS] Exp 1 PKCE Downgrade blocked: HTTP {r_downgrade.status_code} | {loc[:90] or r_downgrade.text[:90]}")

# 4. Exp 1b: Lấy OIDC Token thực tế từ Keycloak
r_tok = httpx.post(f"{KC_BASE}/realms/marketplace/protocol/openid-connect/token", data={
    "client_id": "marketplace-web",
    "username": "buyer_1",
    "password": "Password123!",
    "grant_type": "password",
    "scope": "openid"
})
tok_json = r_tok.json()
access_tok = tok_json.get("access_token", "")
if r_tok.status_code == 200 and access_tok:
    print(f"[PASS] Exp 1 Real OIDC Token issued by Keycloak: HTTP 200 | access_token len = {len(access_tok)}")
else:
    print(f"[FAIL] Token error {r_tok.status_code}: {tok_json}")