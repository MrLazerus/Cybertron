"""The key of the stored secrets on Windows: what can be checked without Windows (encoding, line ends, and that the key is
never an argument or in an output). How it behaves: windows/tests/Test-Secrets.ps1, which needs Windows."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

WINDOWS = Path(__file__).resolve().parent.parent / "windows"
FILES = ("Start-Cybertron.ps1", "Install-Cybertron.ps1", "tests/Test-Secrets.ps1")


class WindowsSecretsTests(unittest.TestCase):
    def setUp(self):
        self.start = (WINDOWS / "Start-Cybertron.ps1").read_text(encoding="ascii")
        self.install = (WINDOWS / "Install-Cybertron.ps1").read_text(encoding="ascii")

    def function(self, text, name):
        return re.search(r"^function %s\b.*?^}" % re.escape(name), text, re.S | re.M).group()

    def test_powershell_5_can_read_the_files(self):
        other = (WINDOWS / "tests" / "Test-InstallFlow.ps1").read_bytes()
        for name in FILES:
            data = (WINDOWS / name).read_bytes()
            data.decode("ascii")
            self.assertEqual(data.count(b"\n") == data.count(b"\r\n"), other.count(b"\n") == other.count(b"\r\n"), name)
            self.assertIn(data.count(b"\r\n"), (0, data.count(b"\n")), name + ": mixed line ends")

    def test_the_key_goes_through_stdin_only(self):
        send = self.function(self.start, "Send-SecretsKey")
        call = re.search(r"Send-ToWsl \((.*?)\) \$key", send).group(1)
        self.assertNotIn("$key", call)
        self.assertIn("$info.RedirectStandardInput = $true", self.start)
        for line in self.start.splitlines():
            if re.search(r"Write-(Host|Output|Error|Warning|Verbose)|MessageBox|Out-File|Set-Content", line):
                self.assertNotRegex(line, r"\$key\b")

    def test_windows_encrypts_it_for_this_user(self):
        self.assertEqual(self.start.count("DataProtectionScope]::CurrentUser"), 2)
        self.assertIn("WriteAllBytes($path + '.new', (Protect-SecretsKey $key))", self.function(self.start, "New-SecretsKey"))

    def test_a_grid_with_a_key_never_gets_a_new_one(self):
        send = self.function(self.start, "Send-SecretsKey")
        host = send[send.index("if ($store -eq 'host')"):send.index("elseif")]
        self.assertNotIn("New-SecretsKey", host)

    def test_no_new_key_while_the_secrets_may_depend_on_one(self):
        send = self.function(self.start, "Send-SecretsKey")
        own = send[send.index("elseif"):]
        self.assertLess(own.index("'pending_id'"), own.index("New-SecretsKey"))
        self.assertLess(own.index("No other key was made"), own.index("New-SecretsKey"))

    def test_a_problem_does_not_stop_the_start(self):
        self.assertRegex(self.start, r"try \{ \$keyAdvice = \[string\]\(Send-SecretsKey \$config\) \}\s+catch")

    def test_the_key_goes_only_after_the_grid(self):
        text = self.function(self.install, "Uninstall-FromWsl")
        self.assertEqual(text.count("Remove-SecretsKeys $distro"), 2)
        self.assertLess(text.index("--unregister'"), text.index("Remove-SecretsKeys $distro"))


if __name__ == "__main__":
    unittest.main()
