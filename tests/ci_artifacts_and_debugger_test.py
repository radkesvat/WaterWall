"""Exercise CI result checks, product staging and real debugger exits in production support."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from zipfile import ZipFile

sys.dont_write_bytecode = True
from package_release_artifacts import package_release_artifacts, RELEASE_PRODUCTS
from stage_ios_artifact import stage_ios_artifact
from windows_packed_application_debug import run_with_gdb


class CTestResultsTest(unittest.TestCase):
    def test_partial_selection_skips_and_failures(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "tests").mkdir()
            wrapper = root / "tests/ci_ctest.py"
            shutil.copyfile(Path(__file__).with_name(wrapper.name), wrapper)
            (root / "CTestTestfile.cmake").write_text(
                'add_test(waterwall.ok /bin/true)\n'
                'add_test(waterwall.skip sh -c "echo SKIP: kernel BPF unavailable; exit 77")\n'
                'set_tests_properties(waterwall.skip PROPERTIES SKIP_RETURN_CODE 77)\n'
                'add_test(waterwall.failure sh -c "echo AssertionError: private-value; exit 1")\n')

            def invoke(name, *selection):
                result = subprocess.run([sys.executable, wrapper, name, *selection, "--", "ctest"],
                                        env=dict(os.environ, GITHUB_STEP_SUMMARY=str(root / "summary")),
                                        cwd=root, capture_output=True, text=True, timeout=15)
                return result.returncode, result.stdout + result.stderr

            self.assertEqual(invoke("complete", "--only", "ok")[0], 0)
            code, output = invoke("partial", "--only", "ok", "missing")
            self.assertNotEqual(code, 0)
            self.assertIn("waterwall.missing", output)
            self.assertNotEqual(invoke("required", "--only", "ok", "skip")[0], 0)
            self.assertNotEqual(invoke("all", "--require", "ok")[0], 0)
            report = root / "build/ci-results/all.xml"
            self.assertNotIn("private-value", report.read_text())
            cases = ET.parse(report).getroot()
            self.assertIn("AssertionError", cases.find("testcase/failure").get("message"))
            self.assertIn("kernel BPF", cases.find("testcase/skipped").get("message"))
            self.assertIn("1 passed, 1 failed, 1 skipped", (root / "summary").read_text())


class ReleaseArtifactsTest(unittest.TestCase):
    def test_release_follows_the_tested_commit_when_the_branch_advances(self):
        selector = Path(__file__).resolve().with_name("select_release_tag.sh")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            version = root / "version.txt"
            version.write_text("1.2.3\n")
            # Keep the fixture independent of the caller's repository, hooks and signing settings.
            env = dict(PATH=os.environ["PATH"], HOME=temporary, GIT_CONFIG_NOSYSTEM="1")

            def git(*args):
                return subprocess.check_output(
                    ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.org", *args],
                    cwd=root, env=env, text=True, timeout=10).strip()

            def select(sha, *, check=True):
                return subprocess.run(["bash", selector, sha, version], cwd=root, env=env,
                                      capture_output=True, text=True, check=check, timeout=10)

            git("init", "-q")
            git("commit", "--allow-empty", "-qm", "tested")
            tested = git("rev-parse", "HEAD")
            git("commit", "--allow-empty", "-qm", "newer push")
            newer = git("rev-parse", "HEAD")
            self.assertEqual(select(tested).stdout, "tag=v1.2.3\n")
            git("tag", "-a", "v1.2.3", tested, "-m", "draft")
            self.assertEqual(select(tested).stdout, "tag=v1.2.3\n")
            self.assertEqual(select(newer).stdout, "")

            git("checkout", "-q", "--detach", tested)
            self.assertNotEqual(select(newer, check=False).returncode, 0)
            version.write_text("1.2.3\ntag=v9.9.9\n")
            self.assertNotEqual(select(tested, check=False).returncode, 0)

    def test_only_the_complete_uploaded_draft_can_be_published(self):
        checker = Path(__file__).with_name("check_release_assets.py")
        with tempfile.TemporaryDirectory() as temporary:
            archives = Path(temporary)
            assets = []
            for name in sorted(RELEASE_PRODUCTS):
                archive = archives / (name + ".zip")
                archive.write_bytes(b"fixture")
                assets.append(dict(name=archive.name, state="uploaded", size=archive.stat().st_size))

            def check(draft):
                return subprocess.run([sys.executable, checker, archives],
                                      input="".join(json.dumps(asset) + "\n" for asset in draft),
                                      capture_output=True, text=True, timeout=10)

            # A retry may replace some products and append the rest in any order.
            complete = check(reversed(assets))
            self.assertEqual(complete.returncode, 0, complete.stderr)
            for reason, draft in (
                ("missing", assets[:-1]),
                ("duplicate", assets + [assets[0]]),
                ("unexpected", assets + [dict(assets[0], name="diagnostics.log")]),
                ("unfinished", assets[:-1] + [dict(assets[-1], state="starter")]),
                ("truncated", assets[:-1] + [dict(assets[-1], size=1)]),
            ):
                with self.subTest(reason=reason):
                    self.assertNotEqual(check(draft).returncode, 0)

    def test_ios_bundle_executables_are_staged_for_release(self):
        for preset, platform in [('ios', 'iphoneos'), ('ios_sim', 'iphonesimulator')]:
            with self.subTest(preset=preset), tempfile.TemporaryDirectory(prefix='Waterwall iOS artifacts ') as temporary:
                root = Path(temporary)
                product = root/'build'/preset/f'Release-{platform}'
                bundle = product/'Waterwall.app'
                bundle.mkdir(parents=True)
                payload = f'final {platform} executable'.encode()
                (bundle/'Waterwall').write_bytes(payload)
                (bundle/'Waterwall').chmod(0o755)
                (bundle/'Info.plist').write_text('bundle metadata')
                (product/'libdependency.a').write_bytes(b'static library')
                staged = root/'artifacts'/preset
                stage_ios_artifact(product.parent, staged)
                self.assertEqual(sorted(path.name for path in staged.iterdir()), ['Waterwall'])
                self.assertEqual((staged/'Waterwall').read_bytes(), payload)
                self.assertTrue(os.access(staged/'Waterwall', os.X_OK))
                downloaded = root/'downloaded'/f'Waterwall-{preset}'
                downloaded.parent.mkdir()
                shutil.copytree(staged, downloaded)
                output = root/'zipped'
                package_release_artifacts(downloaded.parent, output, {downloaded.name})
                with ZipFile(output/(downloaded.name + '.zip')) as archive:
                    self.assertEqual(archive.namelist(), ['Waterwall'])
                    self.assertEqual(archive.read('Waterwall'), payload)

    def test_ios_missing_bundle_executable_fails_preparation(self):
        with tempfile.TemporaryDirectory(prefix='Waterwall iOS artifacts ') as temporary:
            root = Path(temporary)
            product = root/'build'/'ios'/'Release-iphoneos'
            product.mkdir(parents=True)
            (product/'libdependency.a').write_bytes(b'static library')
            with self.assertRaises(ValueError):
                stage_ios_artifact(product.parent, root / "artifacts")

    def test_missing_product_directory_blocks_packaging_until_complete(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "zipped"
            missing = "Waterwall-ios-arm64"
            for name in RELEASE_PRODUCTS - {missing}:
                path = root / name
                path.mkdir()
                (path / ("Waterwall.exe" if "windows" in name else "Waterwall")).write_bytes(b"fixture")
            with self.assertRaisesRegex(ValueError, missing):
                package_release_artifacts(root, output)
            self.assertFalse(output.exists())
            (root / missing).mkdir()
            (root / missing / "Waterwall").write_bytes(b"fixture")
            package_release_artifacts(root, output)
            self.assertEqual({p.stem for p in output.glob("*.zip")}, RELEASE_PRODUCTS)

    def test_release_archives_exclude_debug_and_diagnostics(self):
        with tempfile.TemporaryDirectory(prefix='Waterwall release regression ') as temporary:
            root = Path(temporary)
            artifacts, output = root/'downloaded', root/'zipped'
            linux = artifacts/'Waterwall-linux-gcc-x64'
            windows = artifacts/'Waterwall-windows-arm64'
            diagnostics = artifacts/'Waterwall-linux-unit-debug-test-diagnostics'
            for directory in [linux, windows, diagnostics]:
                directory.mkdir(parents=True)
            (linux/'Waterwall').write_bytes(b'final unix executable')
            (linux/'waterwall_application').write_bytes(b'private comparison executable')
            (windows/'Waterwall.exe').write_bytes(b'final windows executable')
            (windows/'Waterwall.pdb').write_bytes(b'debug symbols')
            (windows/'Waterwall.exe.map').write_bytes(b'linker map')
            (diagnostics/'Waterwall.exe').write_bytes(b'diagnostic executable')
            (diagnostics/'server.key').write_bytes(b'fixture key')
            package_release_artifacts(artifacts, output, {linux.name, windows.name})
            self.assertEqual(sorted(path.name for path in output.iterdir()),
                             [linux.name + '.zip', windows.name + '.zip'])
            for directory, name in [(linux, 'Waterwall'), (windows, 'Waterwall.exe')]:
                with ZipFile(output/(directory.name + '.zip')) as archive:
                    self.assertEqual(archive.namelist(), [name])
                    self.assertEqual(archive.read(name), (directory/name).read_bytes())

    def test_missing_final_executable_rejects_publication(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifacts = root/'Waterwall-linux-gcc-x64'
            artifacts.mkdir()
            (artifacts/'waterwall_application').write_bytes(b'private executable')
            with self.assertRaisesRegex(ValueError, 'No final Waterwall executable'):
                package_release_artifacts(root, root/'zipped', {artifacts.name})

    def test_diagnostics_alone_cannot_become_a_release(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'Waterwall-windows-shutdown-test-diagnostics').mkdir()
            with self.assertRaisesRegex(ValueError, 'Missing products'):
                package_release_artifacts(root, root/'zipped')


@unittest.skipUnless(shutil.which('gdb'), 'GDB is required for debugger execution checks')
class DebuggerTest(unittest.TestCase):
    def run_python(self, code, *arguments):
        self.temporary = tempfile.TemporaryDirectory(prefix='Waterwall debugger regression ')
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        return run_with_gdb([sys.executable, '-c', code, *arguments],
                            cwd=self.directory, timeout=15)

    def test_success_preserves_arguments_and_records_first_command(self):
        arguments = ['spaces stay together', '$literal', '`literal`']
        result = self.run_python('import json,sys; print(json.dumps(sys.argv[1:]))', *arguments)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(json.dumps(arguments).encode(), result.stdout)
        invocation = json.loads((self.directory/'debugger-command.json').read_text())
        self.assertIn('--return-child-result', invocation)
        self.assertNotIn('_amsg_exit', (self.directory/'gdb-command.gdb').read_text())

    def test_nonzero_child_status_is_not_gdb_success(self):
        result = self.run_python('import sys; sys.exit(3)')
        self.assertEqual(result.returncode, 3, result.stdout)

    def test_abort_records_caller_and_fails(self):
        result = self.run_python('import os; os.abort()')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(b'Waterwall fatal breakpoint: abort', result.stdout)
        self.assertIn(b'#0', result.stdout)
        self.assertEqual(result.stdout, (self.directory/'gdb.log').read_bytes())

    @unittest.skipUnless(os.name == 'posix', 'POSIX signal handler fixture')
    def test_handled_signal_is_not_reported_as_a_fatal_exit(self):
        result = self.run_python('import os,signal; '
                                 'signal.signal(signal.SIGABRT, lambda *_: None); '
                                 'os.kill(os.getpid(), signal.SIGABRT); print("signal handled")')
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(b'Waterwall signal stop', result.stdout)
        self.assertIn(b'signal handled', result.stdout)

    def test_replay_stdin_keeps_arguments(self):
        with tempfile.TemporaryDirectory(prefix='Waterwall debugger stdin ') as temporary:
            root = Path(temporary)
            source = root/'saved input.bin'
            source.write_bytes(b'saved startup input')
            result = run_with_gdb([sys.executable, '-c',
                                  'import sys; print(sys.argv[1]); print(sys.stdin.buffer.read())',
                                  'argument with spaces'],
                                  cwd=root, timeout=15, stdin_path=source)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn(b'argument with spaces', result.stdout)
            self.assertIn(b'saved startup input', result.stdout)


if __name__ == '__main__':
    unittest.main()
