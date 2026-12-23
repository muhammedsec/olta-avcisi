# -*- coding: utf-8 -*-
"""set_oauth_client.py — manifest.json'a oauth2 bloğunu ekler/günceller.

Kullanım:
  python tools/set_oauth_client.py <CLIENT_ID>.apps.googleusercontent.com
"""
import json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P = os.path.join(ROOT, "extension", "manifest.json")
SCOPES = ["https://www.googleapis.com/auth/gmail.readonly",
          "https://www.googleapis.com/auth/gmail.modify"]

def main():
    if len(sys.argv) < 2 or ".apps.googleusercontent.com" not in sys.argv[1]:
        print("Kullanım: python tools/set_oauth_client.py <CLIENT_ID>.apps.googleusercontent.com")
        return 1
    cid = sys.argv[1].strip()
    m = json.load(open(P, encoding="utf-8"))
    m["oauth2"] = {"client_id": cid, "scopes": SCOPES}
    json.dump(m, open(P, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print("oauth2 eklendi:", cid)
    print("Şimdi chrome://extensions → eklentiyi Yenile → popup → Google ile giriş.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
