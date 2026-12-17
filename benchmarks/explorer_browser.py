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
from security_knowledge_core.observations import SQLiteObservationReader
from security_knowledge_core.registry import ReferenceConfig
from security_knowledge_core.transport import build_read_service, make_http_server


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", help="optional installed Chromium executable")
    parser.add_argument("--mode", choices=("auto", "webgl", "canvas"), default="auto")
    parser.add_argument("--software", action="store_true", help="opt into software graphics for cloud smoke")
    parser.add_argument("--screenshots", type=Path, help="optional output directory")
    parser.add_argument("--observations-db", type=Path)
    parser.add_argument("--cve-id", help="optional CVE already in the supplied observation DB")
    parser.add_argument("--require-webgpu", action="store_true",
                        help="fail if the browser falls back to another renderer")
    parser.add_argument("--frame-nodes", type=int, choices=(80, 120), default=80)
    parser.add_argument("--frame-ms", type=int, default=1200)
    args = parser.parse_args(argv)
    if args.require_webgpu and (args.mode != "auto" or args.software):
        parser.error("--require-webgpu requires auto mode without --software")
    if not 1000 <= args.frame_ms <= 120000:
        parser.error("--frame-ms must be between 1000 and 120000")
    if bool(args.observations_db) != bool(args.cve_id):
        parser.error("--observations-db and --cve-id must be supplied together")
    return args


def expected_renderer(args):
    if args.require_webgpu:
        return "WebGPU"
    return {"webgl": "WebGL 2", "canvas": "Canvas"}.get(args.mode)


def main():
    args = parse_args()
    from playwright.sync_api import expect, sync_playwright

    if args.screenshots:
        args.screenshots.mkdir(parents=True, exist_ok=True)
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        db = root / "graph.db"
        assert ingest(SQLiteGraphStore(db), ReferenceConfig())["status"] == "ok"
        server = stack.enter_context(make_http_server(build_read_service(db), port=0,
                                    explorer=Explorer(SQLiteGraphReader(db), SQLiteObservationReader(args.observations_db) if args.observations_db else None)))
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
        adapter_info = page.evaluate("""async () => {
          if (!navigator.gpu) return {available: false};
          const adapter = await navigator.gpu.requestAdapter({powerPreference: "high-performance"});
          if (!adapter) return {available: false};
          const info = adapter.info || {};
          const device = await adapter.requestDevice();
          const result = {
            available: true,
            fallback: Boolean(info.isFallbackAdapter || adapter.isFallbackAdapter),
            vendor: info.vendor || "",
            architecture: info.architecture || "",
            description: info.description || "",
            features: [...device.features].sort()
          };
          device.destroy();
          return result;
        }""")
        if args.require_webgpu:
            assert adapter_info["available"], "WebGPU adapter unavailable"
            assert not adapter_info["fallback"], f"WebGPU fallback adapter: {adapter_info}"
        if args.mode != "auto":
            page.locator("#renderer").select_option(args.mode)
        expected = expected_renderer(args)
        if expected:
            expect(page.locator("#renderer-label")).to_have_text(expected, timeout=15000)
        else:
            import re
            expect(page.locator("#renderer-label")).to_have_text(re.compile("^(WebGPU|WebGL 2)$"), timeout=15000)
        backend = page.locator("#renderer-label").inner_text()
        page.wait_for_timeout(500)
        if args.screenshots:
            page.screenshot(path=str(args.screenshots / "overview.png"))
        if args.frame_nodes != 80:
            page.locator("#node-limit").select_option(str(args.frame_nodes))
            expect(page.locator("#counts")).to_contain_text(f"{args.frame_nodes} nodes")
        expect(page.locator("#renderer-label")).to_have_text(backend)
        page.locator("#rotate").click()
        frame_times = page.evaluate("""({duration, backend}) => new Promise((resolve, reject) => {
          const samples=[]; let start, then;
          const watchdog=setTimeout(() => reject(new Error("Frame sample timed out")), duration + 5000);
          function tick(now){
            if(document.querySelector("#renderer-label").textContent.trim() !== backend){
              clearTimeout(watchdog); reject(new Error("Renderer changed during frame sample")); return;
            }
            if(start === undefined) start=now;
            else samples.push(now-then);
            then=now;
            if(now-start>=duration){clearTimeout(watchdog); resolve(samples);}
            else requestAnimationFrame(tick);
          }
          requestAnimationFrame(tick);
        })""", {"duration": args.frame_ms, "backend": backend})
        assert frame_times, "No frame intervals measured"
        page.locator("#rotate").click()
        expect(page.locator("#renderer-label")).to_have_text(backend)
        page.locator("#clusters").click()
        expect(page.locator("#counts")).to_contain_text("1,650 references")
        if args.screenshots:
            page.screenshot(path=str(args.screenshots / "clusters.png"))
        page.locator("#clusters").click()
        page.locator("#node-limit").select_option("120")
        expect(page.locator("#counts")).to_contain_text("120 nodes")
        page.locator("#node-limit").select_option("80")
        expect(page.locator("#counts")).to_contain_text("80 nodes")
        page.locator("#query").fill("password")
        page.locator("#search button").click()
        expect(page.locator("#status")).to_contain_text("lexical results")
        expect(page.locator("#items button").first).to_be_visible()
        page.locator("#query").fill("maswe-0006")
        page.locator("#search button").click()
        expect(page.locator("#view-name")).to_have_text("MASWE-0006")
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
        if args.cve_id:
            page.locator("#query").fill(args.cve_id)
            page.locator("#search button").click()
            expect(page.locator("#view-name")).to_have_text(args.cve_id)
            expect(page.locator(".detail-id")).to_have_text(args.cve_id)
            expect(page.locator("#details")).to_contain_text("Consistency")
            if args.screenshots:
                page.screenshot(path=str(args.screenshots / "advisory.png"))
        page.locator("#query").fill("CWE-999999")
        page.locator("#search button").click()
        expect(page.locator("#status")).to_have_text("Reference not found in the local catalog.")
        page.locator("#renderer").select_option("canvas")
        expect(page.locator("#renderer-label")).to_have_text("Canvas")
        assert not errors, errors
        print(json.dumps({"backend":backend,"browser":browser.version,"software":args.software,
                          "webgpu_adapter":adapter_info,
                          "exported_nodes":len(exported["nodes"]),"page_errors":errors,"status":"ok",
                          "frame_nodes":args.frame_nodes, "frame_duration_requested_ms":args.frame_ms,
                          "frame_duration_measured_ms":round(sum(frame_times), 2),
                          "frame_samples":len(frame_times),
                          "frame_median_ms":round(statistics.median(frame_times), 2) if frame_times else None,
                          "frame_p95_ms":round(sorted(frame_times)[max(0, (95*len(frame_times)+99)//100-1)],2) if frame_times else None}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
