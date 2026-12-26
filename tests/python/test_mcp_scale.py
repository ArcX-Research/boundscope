"""Two real MCP clients reading a full catalog and a large verified retest."""

from hashlib import sha256
import json
import os
from pathlib import Path
import tempfile
import unittest

from mcp import Client, StdioServerParameters


ROOT = Path(__file__).resolve().parents[2]
LENGTH = 16_384
SOURCE = """#include <stdio.h>
int main(void) {
    static unsigned char bytes[16384];
    return fwrite(bytes, 1, sizeof bytes, stdout) != sizeof bytes;
}
"""


def size(document):
    return len(json.dumps(document, separators=(",", ":")).encode())


class Scale(unittest.IsolatedAsyncioTestCase):
    async def call(self, client, tool, **arguments):
        result = await client.call_tool(tool, arguments)
        self.assertFalse(result.is_error, result)
        self.assertLess(size(result.structured_content), 32_000)
        return result.structured_content

    async def pages(self, client, tool, key, **arguments):
        items = []
        for page_number in range(512):
            page = await self.call(client, tool, offset=len(items), **arguments)
            self.assertTrue(page[key])
            items.extend(page[key])
            if page["next_offset"] is None:
                self.assertGreater(page_number, 0)
                return items
            self.assertEqual(page["next_offset"], len(items))
        self.fail("paging did not terminate")

    async def test_two_clients_can_follow_a_large_run(self):
        scratch = tempfile.TemporaryDirectory(dir=ROOT / "target")
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name).resolve()
        (root / "packet.c").write_text(SOURCE)
        cases = [{"id": f"case-{i:02}-" + "c" * 56} for i in range(64)]
        targets = [{
            "id": f"fixture-{i:02}", "root": ".", "language": "c",
            "sources": ["packet.c"], "protected": ["packet.c"], "cases": cases,
            "limits": {"test_timeout_ms": 15_000, "output_bytes": 32_768},
        } for i in range(64)]
        config = root / "targets.json"
        config.write_text(json.dumps({
            "schema": "boundscope.targets.v2", "targets": targets,
            "compiler": os.environ.get("BOUNDSCOPE_TEST_CLANG", "/usr/bin/clang"),
        }))
        server = StdioServerParameters(
            command=str(ROOT / "target/debug/boundscope-mcp"),
            args=["--config", str(config), "--store", str(root / "store")],
        )
        async with Client(server, read_timeout_seconds=180) as operator, \
                Client(server, read_timeout_seconds=180) as reviewer:
            registered = await self.pages(reviewer, "list_targets", "targets")
            self.assertEqual([t["id"] for t in registered], [t["id"] for t in targets])
            for target in registered:
                self.assertEqual([c["id"] for c in target["cases"]], [c["id"] for c in cases])

            first = await self.call(operator, "run_checks", target=targets[0]["id"])
            second = await self.call(reviewer, "retest", report_id=first["id"])
            for summary in (first, second):
                self.assertEqual(summary["outcome_class"], "clean", summary)
                self.assertEqual(summary["execution"], "complete")
                self.assertEqual(summary["cases_executed"], len(cases))
                self.assertLess(size(summary), 8_000)
                self.assertEqual(summary["profiles"][0]["cases_omitted"], len(cases))
                self.assertEqual(summary["case_details"], {"tool": "get_report", "arguments": {
                    "report_id": summary["id"], "detail": "full", "case": cases[0]["id"]}})
            self.assertEqual(second["comparison"]["baseline"], "verified")
            self.assertEqual(second["comparison"]["baseline_report_id"], first["id"])
            self.assertEqual(second["protected_files"], "unchanged")
            report_id = second["id"]
            events = await self.pages(operator, "get_trace", "events", trace_id=report_id)
            self.assertEqual(events[-1]["detail"]["event"], "report_saved")

            oversized = await operator.call_tool("get_report", {"report_id": report_id, "detail": "full"})
            self.assertTrue(oversized.is_error)
            self.assertEqual(json.loads(oversized.content[0].text)["error"]["code"], "response_too_large")
            # Follow the saved case order even after the catalog is gone.
            config.unlink()
            saved = await self.call(operator, "get_report", report_id=report_id)
            request = saved["case_details"]
            self.assertEqual(request, second["case_details"])
            for expected in cases[:2]:
                detail = await self.call(reviewer, request["tool"], **request["arguments"])
                self.assertEqual(detail["case_filter"], expected["id"])
                current, = detail["evidence"]["profiles"][0]["cases"]
                compared, = detail["comparison"]["detail"]["profiles"][0]["cases"]
                self.assertEqual(current["id"], expected["id"])
                self.assertEqual(compared["case_id"], expected["id"])
                request = detail["next_case"]
            case = cases[-1]["id"]
            detail = await self.call(operator, "get_report", report_id=report_id, detail="full", case=case)
            self.assertEqual(detail["case_filter"], case)
            self.assertNotIn("next_case", detail)
            selected, = detail["evidence"]["profiles"][0]["cases"]
            self.assertEqual(selected["id"], case)
            self.assertEqual(selected["streams"]["stdout"]["sha256"], sha256(bytes(LENGTH)).hexdigest())
            # Every NUL expands to eight printable characters. The raw page
            # requested here cannot fit on the wire after escaping.
            offset = 0
            while offset < LENGTH:
                result = await self.call(reviewer, "get_report", report_id=report_id, case=case,
                                         stream={"of": "case", "name": "stdout",
                                                 "offset": offset, "max_bytes": LENGTH})
                page = result["untrusted"]
                self.assertEqual(page["offset"], offset)
                self.assertEqual(page["total_bytes"], LENGTH)
                self.assertFalse(page["capture_truncated"])
                self.assertGreater(page["bytes"], 0)
                self.assertEqual(page["text"], r"\u{0000}" * page["bytes"])
                offset += page["bytes"]
                self.assertLessEqual(offset, LENGTH)
                self.assertEqual(page["next_offset"], offset if offset < LENGTH else None)


if __name__ == "__main__":
    unittest.main()
