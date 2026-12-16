"""Optional real-browser smoke and descriptive frame timing for Explorer."""
import argparse
from contextlib import ExitStack
import json
import statistics
from pathlib import Path
import tempfile
import threading

from security_knowledge_core.explorer import Explorer
from security_knowledge_core.graph import SQLiteGraphReader, SQLiteGraphStore
from security_knowledge_core.ingest import ingest
from security_knowledge_core.registry import ReferenceConfig
from security_knowledge_core.transport import build_read_service, make_http_server


def main():
    from playwright.sync_api import expect, sync_playwright

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", help="optional installed Chromium executable")
    parser.add_argument("--mode", choices=("auto", "webgl", "canvas"), default="auto")
    parser.add_argument("--software", action="store_true", help="opt into software graphics for cloud smoke")
    parser.add_argument("--screenshots", type=Path, help="optional output directory")
    args = parser.parse_args()
    if args.screenshots:
        args.screenshots.mkdir(parents=True, exist_ok=True)
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        db = root / "graph.db"
        assert ingest(SQLiteGraphStore(db), ReferenceConfig())["status"] == "ok"
        server = stack.enter_context(make_http_server(build_read_service(db), port=0,
                                    explorer=Explorer(SQLiteGraphReader(db))))
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        stack.callback(worker.join, 5)
        stack.callback(server.shutdown)
        p = stack.enter_context(sync_playwright())
        flags = ["--no-sandbox", "--no-zygote", "--use-angle=swiftshader",
                 "--enable-unsafe-swiftshader", "--ignore-gpu-blocklist"] if args.software else []
        if args.software and args.mode == "webgl":
            flags.append("--disable-webgpu")
        browser = p.chromium.launch(executable_path=args.chromium, args=flags)
        stack.callback(browser.close)
        page = browser.new_page(viewport={"width":1440,"height":900}, accept_downloads=True,
                                reduced_motion="reduce")
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(f"http://127.0.0.1:{server.server_port}/")
        expect(page.locator("#counts")).to_contain_text("80 nodes")
        if args.mode != "auto":
            page.locator("#renderer").select_option(args.mode)
        expected = {"webgl":"WebGL 2", "canvas":"Canvas"}.get(args.mode)
        if expected:
            expect(page.locator("#renderer-label")).to_have_text(expected, timeout=15000)
        else:
            import re
            expect(page.locator("#renderer-label")).to_have_text(re.compile("^(WebGPU|WebGL 2)$"), timeout=15000)
        backend = page.locator("#renderer-label").inner_text()
        page.wait_for_timeout(500)
        if args.screenshots:
            page.screenshot(path=str(args.screenshots / "overview.png"))
        page.locator("#rotate").click()
        frame_times = page.evaluate("""() => new Promise(resolve => {
          const samples=[]; let then=performance.now(), start=then;
          function tick(now){samples.push(now-then);then=now;
            if(now-start>=1200)resolve(samples.slice(1));else requestAnimationFrame(tick);}
          requestAnimationFrame(tick);
        })""")
        page.locator("#rotate").click()
        page.locator("#clusters").click()
        if args.screenshots:
            page.screenshot(path=str(args.screenshots / "clusters.png"))
        page.locator("#clusters").click()
        page.locator("#query").fill("MASWE-0006")
        page.locator("#search button").click()
        expect(page.locator("#status")).to_contain_text("results")
        page.locator("#items button").first.click()
        expect(page.locator(".detail-id")).to_have_text("MASWE-0006")
        expect(page.locator("#counts")).to_contain_text("48 nodes")
        page.locator("#depth").select_option("1")
        expect(page.locator("#counts")).to_contain_text("16 nodes")
        page.locator("#dimension").click()
        expect(page.locator("#dimension")).to_have_text("3D view")
        with page.expect_download() as download:
            page.locator("#export").click()
        exported = json.loads(download.value.path().read_text())
        assert len(exported["nodes"]) == 16
        expect(page.locator("#renderer-label")).to_have_text(backend)
        if args.screenshots:
            page.screenshot(path=str(args.screenshots / "detail.png"))
        page.locator("#renderer").select_option("canvas")
        expect(page.locator("#renderer-label")).to_have_text("Canvas")
        assert not errors, errors
        print(json.dumps({"backend":backend,"browser":browser.version,"software":args.software,
                          "exported_nodes":len(exported["nodes"]),"page_errors":errors,"status":"ok",
                          "frame_samples":len(frame_times),
                          "frame_median_ms":round(statistics.median(frame_times), 2) if frame_times else None,
                          "frame_p95_ms":round(sorted(frame_times)[max(0, int(len(frame_times)*.95)-1)],2) if frame_times else None}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
