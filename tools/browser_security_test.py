"""Real Chromium MV3/offscreen/Worker test; malicious documents are bytes, never opened.
Runs against an isolated throwaway profile. No account login or mailbox mutations.
"""
import json
import pathlib
import tempfile
from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parents[1]
REPORT = ROOT / "tools" / "security_corpus" / "browser_results.json"

def main():
    results, blocked = [], []
    with tempfile.TemporaryDirectory(prefix="olta-browser-", dir=r"C:\Users\pentester\AppData\Local\Temp\opencode") as profile:
        with sync_playwright() as p:
            extension = str(ROOT / "extension")
            context = p.chromium.launch_persistent_context(profile, headless=True, channel="chromium", args=[
                "--disable-extensions-except=" + extension, "--load-extension=" + extension,
                "--no-first-run", "--disable-background-networking"
            ])
            context.route("http://**/*", lambda route: (blocked.append(route.request.url), route.abort()))
            context.route("https://**/*", lambda route: (blocked.append(route.request.url), route.abort()))
            sw = context.service_workers[0] if context.service_workers else context.wait_for_event("serviceworker")
            extension_id = sw.url.split("/")[2]
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto("chrome-extension://" + extension_id + "/popup.html")
            page.set_default_timeout(120000)
            def analyze(raw):
                return page.evaluate("raw => chrome.runtime.sendMessage({type:'ANALYZE_EML',raw})", raw)
            neutral = "From: Ayse <ayse@example.org>\r\nSubject: Toplanti notlari\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + "Merhaba, toplantida gorusulen gundem ve proje notlari asagidadir. Iyi calismalar. " * 15
            first = analyze(neutral)
            assert first.get("ok"), first
            assert first["result"]["band"] != "quarantine", first
            results.append({"case": "neutral EML", "band": first["result"]["band"], "status": first["result"].get("attachment_status")})
            sample = pathlib.Path(r"C:\Users\pentester\Downloads\Request for Quotation from HIDAYATH RFQ-TM 26 2581.eml")
            if sample.exists():
                rfq = analyze(sample.read_bytes().decode("latin1"))
                assert rfq.get("ok"), rfq
                r = rfq["result"]
                assert r["band"] == "quarantine", r
                assert r.get("attachment_risk", 0) >= 85, r
                results.append({"case": "real RFQ EML static bytes", "band": r["band"], "risk": r["attachment_risk"],
                    "status": r.get("attachment_status"), "yara": r.get("yara"), "errors": r.get("attachment_errors")})
                assert r.get("yara", {}).get("artifacts", 0) > 1, "Extracted objects never reached YARA"
                assert all(not a.get("confirmed") for a in r.get("cve_context", [])), r.get("cve_context")
            import base64
            hepsi_dir = pathlib.Path(r"C:\Users\pentester\Downloads\emails_son_savas\gmails")
            hepsi = next((p for p in hepsi_dir.glob("*.eml") if "HB-2214873" in p.name), None) if hepsi_dir.exists() else None
            if hepsi:
                answer = analyze(hepsi.read_bytes().decode("utf-8", "replace"))
                assert answer.get("ok"), answer
                data = answer["result"]
                assert data["band"] == "quarantine", data
                assert "arşiv indirme" in " ".join(data.get("url_reasons", []) + data.get("reasons", [])), data
                results.append({"case": "Hepsiburada display-name spoof + ZIP link (no attachment)",
                    "band": data["band"], "score": data["score"], "policy": data["policy"],
                    "attachment_status": data.get("attachment_status"), "attachments": len(data.get("attachments", []))})
            document=ROOT / "tools" / "fixtures" / "benign.pdf"
            if document.exists():
                filename=document.name
                raw=("From: Test <test@example.org>\r\nSubject: Proje belgesi\r\nMIME-Version: 1.0\r\n"
                     "Content-Type: multipart/mixed; boundary=clean-test\r\n\r\n--clean-test\r\n"
                     "Content-Type: text/plain\r\n\r\n" + "Toplanti ve proje notlari ektedir. Iyi calismalar. "*20 +
                     '\r\n--clean-test\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename="'+filename+'"\r\n'
                     "Content-Transfer-Encoding: base64\r\n\r\n" + base64.b64encode(document.read_bytes()).decode() + "\r\n--clean-test--\r\n")
                answer=analyze(raw)
                assert answer.get("ok"),answer
                data=answer["result"]
                assert data["band"]!="quarantine", data
                assert not any(m.get("verdict")=="malicious" for m in data.get("yara",{}).get("matches",[])),data
                results.append({"case":"real benign PDF with YARA: "+filename,"band":data["band"],
                    "risk":data.get("attachment_risk"),"status":data.get("attachment_status"),"yara":data.get("yara")})
            script = pathlib.Path(r"C:\Users\pentester\Downloads\HalkBank_03838_Dekont.js")
            if script.exists():
                raw = ("From: Test <test@example.org>\r\nSubject: Statik test\r\nMIME-Version: 1.0\r\n"
                       "Content-Type: multipart/mixed; boundary=bytes-test\r\n\r\n--bytes-test\r\n"
                       "Content-Type: text/plain\r\n\r\nStatic byte inspection only.\r\n--bytes-test\r\n"
                       "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=sample.js\r\n"
                       "Content-Transfer-Encoding: base64\r\n\r\n" + base64.b64encode(script.read_bytes()).decode() + "\r\n--bytes-test--\r\n")
                answer=analyze(raw)
                assert answer.get("ok"), answer
                data=answer["result"]
                assert data["band"]=="quarantine", data
                assert data.get("yara",{}).get("matches"), "No structural YARA evidence for HalkBank script"
                results.append({"case":"HalkBank JS bytes; never executed", "band":data["band"],
                    "status":data.get("attachment_status"),"yara":data.get("yara")})
            contexts = page.evaluate("() => chrome.runtime.getContexts({contextTypes:['OFFSCREEN_DOCUMENT']})")
            assert len(contexts) == 1, contexts
            assert not errors, errors
            results.append({"case": "MV3 offscreen document", "count": len(contexts), "page_errors": errors, "external_requests_blocked": blocked})
            context.close()
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps({"results": results}, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"browser_tests": "PASS", "report": str(REPORT), "cases": len(results)}, ensure_ascii=True))

if __name__ == "__main__":
    main()
