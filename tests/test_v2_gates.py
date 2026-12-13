"""T03-A.1 final gates: module isolation, refusal surface and front-end syntax."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "core"
sys.path.insert(0, str(CORE))


class IsolationGateTests(unittest.TestCase):

    def test_prototype_layer_never_loads_the_legacy_launcher(self):
        """新代理路径不得间接拉起旧 TUN 启动链路。"""
        code = (
            "import sys; sys.path.insert(0, 'core');"
            "import app_proxy_runtime, app_proxy_config, app_proxy_policy, app_proxy_monitor;"
            "print(sorted(m for m in ('runner', 'config_builder', 'optimizer', 'env_check')"
            " if m in sys.modules))"
        )
        result = subprocess.run([sys.executable, "-E", "-c", code], cwd=str(ROOT),
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr[-400:])
        self.assertEqual(result.stdout.strip(), "[]", "原型层引入了遗留启动模块")

    def test_prototype_entry_point_has_no_legacy_start_call(self):
        source = (ROOT / "scripts" / "proto_app_proxy.py").read_text(encoding="utf-8")
        for forbidden in ("desktop_start", "runner.start", "config_builder", "start(nodes"):
            self.assertNotIn(forbidden, source, forbidden)

    def test_entry_point_refuses_real_launch_without_side_effects(self):
        for command in ("start", "claude"):
            with self.subTest(command=command):
                result = subprocess.run([sys.executable, "-E", "-X", "utf8", str(ROOT / "scripts" / "proto_app_proxy.py"), command],
                                        cwd=str(ROOT), capture_output=True, encoding="utf-8", timeout=30)
                self.assertEqual(result.returncode, 2)
                self.assertIn("第一审批节点", result.stderr)


class FrontEndGateTests(unittest.TestCase):

    def test_whole_dashboard_javascript_passes_node_check(self):
        import shutil
        node = shutil.which("node")
        if not node:
            self.skipTest("需要可选的 Node.js 校验前端语法")
        import runner
        html = runner.DASHBOARD_HTML
        start = html.index("<script>") + len("<script>")
        script = html[start:html.index("</script>")]
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "dashboard.js"
            path.write_text(script, encoding="utf-8")
            result = subprocess.run([node, "--check", str(path)], capture_output=True,
                                    text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr[-600:])


if __name__ == "__main__":
    unittest.main()
