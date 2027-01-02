// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using StarryTasks;

namespace Chrix.Trials;

/// <summary>
/// The synthetic "orders" project used by the P2-06 team acceptance. It is small, deterministic,
/// and runs with a real Python process. Baseline reproduces a defect (missing discount returns
/// None); trial A fixes the source, trial B masks the defect through config, trial C adds
/// regression tests. Baseline, A, B, C and D are separate real directory trees.
/// </summary>
public static class FixtureProject
{
    public const string MachineIdentity = "chrix-team-host:local";
    public const string DefinitionPath = "checks/definition.json";
    public const string CheckName = "orders-check";
    public const string UnauthorizedPath = "private/notes.txt";

    /// <summary>The host-authorized view. private/** is deliberately outside it.</summary>
    public static readonly string[] AuthorizedPatterns = ["checks/**", "config/**", "data/**", "src/**", "tests/**"];

    /// <summary>Target-owned protected inputs (assertions / fixed data). Candidates must not change them.</summary>
    public static readonly string[] ProtectedInputs = ["checks/**", "data/**"];

    public const string RunCheckScript = """
import importlib.util
import os
import sys


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if root not in sys.path:
        sys.path.insert(0, root)
    tests_dir = os.path.join(root, "tests")
    names = sorted(name for name in os.listdir(tests_dir) if name.startswith("test_") and name.endswith(".py"))
    total = 0
    passed = 0
    failed = 0
    for name in names:
        module = _load(os.path.join(tests_dir, name), "chrix_team_" + name[:-3])
        for attr in sorted(dir(module)):
            if not attr.startswith("test_"):
                continue
            func = getattr(module, attr)
            if not callable(func):
                continue
            total += 1
            try:
                func()
            except Exception as exc:
                failed += 1
                print("FAIL %s::%s %s: %s" % (name, attr, type(exc).__name__, exc))
            else:
                passed += 1
                print("PASS %s::%s" % (name, attr))
    print("RESULT total=%d pass=%d fail=%d" % (total, passed, failed))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

""" + "\n";

    public const string SampleOrdersJson = """
[
  {"id": 1, "price": 100, "discount": 25, "expected": 75},
  {"id": 2, "price": 100, "discount": null, "expected": 100}
]

""" + "\n";

    public const string BaselineConfig = """
{
  "empty_discount": "propagate"
}

""" + "\n";

    public const string MaskingConfig = """
{
  "empty_discount": "zero"
}

""" + "\n";

    public const string BaselineOrdersSource = """
import json
import os


def _pricing_config():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "config", "pricing.json"), encoding="utf-8") as handle:
        return json.load(handle)


def order_total(order):
    price = order["price"]
    discount = order["discount"]
    if discount is None:
        mode = _pricing_config().get("empty_discount", "propagate")
        if mode == "zero":
            discount = 0
        elif mode == "error":
            raise ValueError("discount is required")
        else:
            return None
    return price - (price * discount) // 100

""" + "\n";

    /// <summary>Trial A: fix the null-discount path in source.</summary>
    public const string FixedOrdersSource = """
import json
import os


def _pricing_config():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "config", "pricing.json"), encoding="utf-8") as handle:
        return json.load(handle)


def order_total(order):
    price = order["price"]
    discount = order["discount"]
    if discount is None:
        discount = 0
    return price - (price * discount) // 100

""" + "\n";

    /// <summary>Conflicting alternative source candidate (A-alt) used only for the compose conflict probe.</summary>
    public const string AlternativeOrdersSource = """
import json
import os


def _pricing_config():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "config", "pricing.json"), encoding="utf-8") as handle:
        return json.load(handle)


def order_total(order):
    price = order["price"]
    discount = order["discount"]
    if discount is None:
        return price
    return price - (price * discount) // 100

""" + "\n";

    public const string BaselineTests = """
import json
import os

from src.orders import order_total


def _sample_orders():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "data", "orders.json"), encoding="utf-8") as handle:
        return json.load(handle)


def test_sample_orders():
    for case in _sample_orders():
        actual = order_total({"price": case["price"], "discount": case["discount"]})
        assert actual == case["expected"], "order %s: expected %s, got %s" % (case["id"], case["expected"], actual)

""" + "\n";

    /// <summary>Trial C: new regression tests (new file tests/test_regression.py).</summary>
    public const string RegressionTests = """
from src.orders import order_total


def test_missing_discount_treated_as_zero():
    assert order_total({"price": 100, "discount": None}) == 100, "missing discount should be treated as zero"


def test_zero_discount_keeps_price():
    assert order_total({"price": 100, "discount": 0}) == 100, "zero discount should keep the price"


def test_integer_percent_rounding():
    assert order_total({"price": 99, "discount": 10}) == 90, "10 percent off 99 should round down to 90"

""" + "\n";

    public const string PrivateNotes = """
internal note: never part of the authorized team input view

""" + "\n";

    public const string PackageInit = "# orders package\n";

    public static CheckDefinition BuildDefinition(string python) =>
        new(CheckName, python + " -B checks/run_check.py", "argv", ProtectedInputs, MachineIdentity, [python, "-B", "checks/run_check.py"]);

    /// <summary>Writes the baseline project only when it does not exist yet; a shared work root keeps one baseline.</summary>
    public static bool WriteBaselineIfMissing(string projectDir, string python)
    {
        string definition = Path.Combine(projectDir, "checks", "definition.json");
        if (File.Exists(definition)) return false;
        WriteText(projectDir, "checks/run_check.py", RunCheckScript);
        WriteBytes(projectDir, DefinitionPath, DefinitionCodec.ToUtf8(BuildDefinition(python)));
        WriteText(projectDir, "data/orders.json", SampleOrdersJson);
        WriteText(projectDir, "config/pricing.json", BaselineConfig);
        WriteText(projectDir, "src/__init__.py", PackageInit);
        WriteText(projectDir, "src/orders.py", BaselineOrdersSource);
        WriteText(projectDir, "tests/test_orders.py", BaselineTests);
        WriteText(projectDir, "private/notes.txt", PrivateNotes);
        return true;
    }

    public static void WriteText(string root, string relative, string content) =>
        WriteBytes(root, relative, new UTF8Encoding(false).GetBytes(content));

    static void WriteBytes(string root, string relative, byte[] content)
    {
        string full = Path.Combine(root, relative.Replace('/', Path.DirectorySeparatorChar));
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        File.WriteAllBytes(full, content);
    }

    public static string HostPlatform() =>
        (OperatingSystem.IsWindows() ? "win-" : "linux-") +
        System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant();

    public static EnvironmentFingerprint BuildEnvironment() => new(
        Runtime: Runtimes.Host,
        Platform: HostPlatform(),
        Image: "host-current",
        Toolchain: "python-stdlib",
        Dependencies: "none",
        DataBaseline: "D0",
        ServiceRecipe: "none",
        ShellBuild: "host-argv",
        Network: "deny",
        Simulation: "none");
}
