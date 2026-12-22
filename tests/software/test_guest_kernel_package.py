# SPDX-License-Identifier: GPL-2.0-or-later
"""Fast packaging gate checks for the guest kernel PE images in tools/chrix-build.ps1.

Both guest kernels are x64-host PE32+ images emitted by native/g1/kernel/pe.py:
host machine 0x8664, optional-header magic PE32+ and a first dedicated `.chrix`
section at RVA 0x1000 whose raw start is the CHRXG1 ABI descriptor (tag
`CHRXG1\\0\\0`, hook magic 0x334d4d494f435258 at +112, guest machine 62 for the
amd64 kernel or 183 for the arm64 kernel at +128, ABI version 1 at +132).

Only the `-KernelGateOnly` path of tools/chrix-build.ps1 is invoked: no compiler,
dotnet, WSL, AOT, asset or full build work runs. The known read-only amd64
reference package is a positive fixture; synthetic negative PE fixtures cover the
wrong host machine, missing/duplicated/misplaced `.chrix` sections, wrong
descriptor fields, out-of-range data and existing destinations. Only temporary
directories are written; the reference package is never modified.
"""
import hashlib
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BUILD = ROOT / 'tools' / 'chrix-build.ps1'
REFERENCE = Path('.work') / 'core-m1' / 'final-package' / 'x64' / 'chrix-kernel.dll'

PE_OFFSET = 0x80
OPTIONAL_SIZE = 240
SECTION_TABLE_OFFSET = PE_OFFSET + 24 + OPTIONAL_SIZE
CHRIX_RVA = 0x1000
CHRIX_VSIZE = 0xF000
CHRIX_RAW = 0x400
CHRIX_RAW_SIZE = 0x200
HOOK_MAGIC = 0x334D4D494F435258
CHRIX_TAG = b'CHRXG1\0\0'


def find_powershell():
    for name in ('pwsh', 'powershell'):
        found = shutil.which(name)
        if found:
            return found
    return None


def find_reference_kernel():
    for base in (ROOT, *ROOT.parents):
        candidate = base / REFERENCE
        if candidate.is_file():
            return candidate
    return None


def descriptor_bytes(machine=62, version=1, tag=CHRIX_TAG, hook_magic=HOOK_MAGIC):
    desc = bytearray(136)
    desc[0:8] = tag
    struct.pack_into('<Q', desc, 112, hook_magic)
    struct.pack_into('<II', desc, 128, machine, version)
    return bytes(desc)


def make_guest_kernel(*, machine=62, version=1, host_machine=0x8664, opt_magic=0x20B,
                      tag=CHRIX_TAG, hook_magic=HOOK_MAGIC, sections=None,
                      descriptor=None, size=None):
    """Build a minimal PE32+ fixture; the default section is pe.py's `.chrix`."""
    if sections is None:
        sections = [('.chrix', CHRIX_VSIZE, CHRIX_RVA, CHRIX_RAW_SIZE, CHRIX_RAW)]
    encoded = []
    for name, vsize, rva, rsize, rptr in sections:
        if isinstance(name, str):
            name = name.encode('ascii')
        name = name[:8].ljust(8, b'\0')
        encoded.append((name, vsize, rva, rsize, rptr))
    header = bytearray(SECTION_TABLE_OFFSET + 40 * len(encoded))
    header[0:2] = b'MZ'
    struct.pack_into('<I', header, 0x3C, PE_OFFSET)
    struct.pack_into('<4sHHIIIHH', header, PE_OFFSET, b'PE\0\0', host_machine,
                     len(encoded), 0, 0, 0, OPTIONAL_SIZE, 0x2022)
    struct.pack_into('<H', header, PE_OFFSET + 24, opt_magic)
    for index, (name, vsize, rva, rsize, rptr) in enumerate(encoded):
        struct.pack_into('<8sIIIIIIHHI', header, SECTION_TABLE_OFFSET + 40 * index,
                         name, vsize, rva, rsize, rptr, 0, 0, 0, 0, 0x40000040)
    end = max([len(header)] + [rptr + rsize for _, _, _, rsize, rptr in encoded])
    image = bytearray(end)
    image[:len(header)] = header
    if descriptor is None:
        descriptor = descriptor_bytes(machine, version, tag, hook_magic)
    if descriptor:
        for name, _, _, _, rptr in encoded:
            if name == b'.chrix\0\0' and rptr and rptr + len(descriptor) <= len(image):
                image[rptr:rptr + len(descriptor)] = descriptor
    if size is not None:
        del image[size:]
    return bytes(image)


def patch_bytes(image, offset, data):
    mutated = bytearray(image)
    mutated[offset:offset + len(data)] = data
    return bytes(mutated)


def kernel_shape(image):
    """Independent reader: host machine, `.chrix` RVA, tag, hook magic, (machine, ver)."""
    pe = struct.unpack_from('<I', image, 0x3C)[0]
    if image[:2] != b'MZ' or image[pe:pe + 4] != b'PE\0\0':
        raise ValueError('not a PE image')
    host_machine = struct.unpack_from('<H', image, pe + 4)[0]
    section_count = struct.unpack_from('<H', image, pe + 6)[0]
    opt_size = struct.unpack_from('<H', image, pe + 20)[0]
    table = pe + 24 + opt_size
    chrix = None
    for index in range(section_count):
        name, _, rva, _, raw_ptr = struct.unpack_from('<8sIIII', image, table + 40 * index)
        if name == b'.chrix\0\0':
            chrix = (rva, raw_ptr)
    if chrix is None:
        raise ValueError('missing .chrix section')
    rva, raw_ptr = chrix
    desc = image[raw_ptr:raw_ptr + 136]
    return (host_machine, rva, desc[:8], struct.unpack_from('<Q', desc, 112)[0],
            struct.unpack_from('<II', desc, 128))


class GuestKernelGateTests(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.pwsh = find_powershell()
        if not cls.pwsh:
            raise unittest.SkipTest('PowerShell is not available')
        if not BUILD.is_file():
            raise unittest.SkipTest(f'build script not found: {BUILD}')
        cls.reference = find_reference_kernel()

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='chrix-kernel-gate-'))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.out = self.tmp / 'out'
        self.fixtures = self.tmp / 'fixtures'
        self.fixtures.mkdir()
        self.missing = self.tmp / 'absent' / 'chrix-kernel.dll'

    def fixture(self, name, data):
        path = self.fixtures / name
        path.write_bytes(data)
        return path

    def run_gate(self, *, kernel=None, arm64=None, out=None):
        args = [self.pwsh, '-NoProfile', '-NonInteractive', '-File', str(BUILD),
                '-KernelGateOnly', '-Out', str(out or self.out)]
        if kernel is not None:
            args += ['-Kernel', str(kernel)]
        if arm64 is not None:
            args += ['-Arm64Kernel', str(arm64)]
        return subprocess.run(args, capture_output=True, text=True, encoding='utf-8',
                              errors='replace', timeout=60)

    def assert_passed(self, result):
        self.assertEqual(result.returncode, 0,
                         msg=f'stdout:\n{result.stdout}\nstderr:\n{result.stderr}')
        self.assertIn('kernel gate passed', result.stdout)

    def assert_failed(self, result, *needles):
        self.assertNotEqual(result.returncode, 0,
                            msg=f'expected failure, stdout:\n{result.stdout}')
        combined = result.stdout + '\n' + result.stderr
        for needle in needles:
            self.assertIn(needle, combined)

    def output_files(self):
        if not self.out.exists():
            return []
        return sorted(path.relative_to(self.out).as_posix()
                      for path in self.out.rglob('*') if path.is_file())

    # --- known reference package ------------------------------------------

    def test_reference_package_amd64_kernel_passes_gate(self):
        if self.reference is None:
            self.skipTest('known amd64 reference package is not present')
        before = hashlib.sha256(self.reference.read_bytes()).hexdigest()
        shape = kernel_shape(self.reference.read_bytes())
        self.assertEqual(shape[0], 0x8664, 'reference host PE must be x64')
        self.assertEqual(shape[1], 0x1000, 'reference .chrix must be at RVA 0x1000')
        self.assertEqual(shape[2], CHRIX_TAG, 'reference CHRXG1 tag')
        self.assertEqual(shape[3], HOOK_MAGIC, 'reference hook magic')
        self.assertEqual(shape[4], (62, 1), 'reference guest machine 62 / version 1')

        result = self.run_gate(kernel=self.reference)
        self.assert_passed(result)
        self.assertIn('kernel amd64 <-', result.stdout)
        self.assertIn('[optional] worker/chrix-kernel.dll: missing', result.stdout)
        copied = self.out / 'x64' / 'chrix-kernel.dll'
        self.assertTrue(copied.is_file())
        self.assertEqual(hashlib.sha256(copied.read_bytes()).hexdigest(), before)
        self.assertEqual(self.output_files(), ['x64/chrix-kernel.dll'])
        self.assertFalse((self.out / 'worker' / 'chrix-kernel.dll').exists())
        after = hashlib.sha256(self.reference.read_bytes()).hexdigest()
        self.assertEqual(before, after, 'reference package must stay read-only')

    # --- both gate directions ---------------------------------------------

    def test_synthetic_x64_host_arm64_descriptor_passes_arm64_gate(self):
        arm_fixture = self.fixture('arm64.dll', make_guest_kernel(machine=183))
        amd_fixture = self.fixture('amd64.dll', make_guest_kernel(machine=62))
        result = self.run_gate(kernel=amd_fixture, arm64=arm_fixture)
        self.assert_passed(result)
        self.assertIn('kernel amd64 <-', result.stdout)
        self.assertIn('kernel arm64 <-', result.stdout)
        self.assertEqual(self.output_files(),
                         ['worker/chrix-kernel.dll', 'x64/chrix-kernel.dll'])
        self.assertEqual((self.out / 'x64' / 'chrix-kernel.dll').read_bytes(), amd_fixture.read_bytes())
        self.assertEqual((self.out / 'worker' / 'chrix-kernel.dll').read_bytes(), arm_fixture.read_bytes())

    def test_amd64_kernel_is_rejected_by_arm64_gate_and_reverse(self):
        amd_fixture = self.fixture('amd64.dll', make_guest_kernel(machine=62))
        arm_fixture = self.fixture('arm64.dll', make_guest_kernel(machine=183))

        result = self.run_gate(kernel=amd_fixture, arm64=amd_fixture, out=self.tmp / 'out-swap-arm')
        self.assert_failed(result, 'worker/chrix-kernel.dll', 'not a valid arm64 guest kernel',
                           'descriptor guest machine 62 != expected 183',
                           'missing required runtime components: worker/chrix-kernel.dll')
        self.assertTrue((self.tmp / 'out-swap-arm' / 'x64' / 'chrix-kernel.dll').is_file())
        self.assertFalse((self.tmp / 'out-swap-arm' / 'worker' / 'chrix-kernel.dll').exists())

        result = self.run_gate(kernel=arm_fixture, arm64=arm_fixture, out=self.tmp / 'out-swap-x64')
        self.assert_failed(result, 'x64/chrix-kernel.dll', 'not a valid amd64 guest kernel',
                           'descriptor guest machine 183 != expected 62',
                           'missing required runtime components: x64/chrix-kernel.dll')
        self.assertFalse((self.tmp / 'out-swap-x64' / 'x64' / 'chrix-kernel.dll').exists())
        self.assertTrue((self.tmp / 'out-swap-x64' / 'worker' / 'chrix-kernel.dll').is_file())

    def test_reference_kernel_rejected_as_arm64(self):
        if self.reference is None:
            self.skipTest('known amd64 reference package is not present')
        result = self.run_gate(kernel=self.reference, arm64=self.reference)
        self.assert_failed(result, 'not a valid arm64 guest kernel',
                           'descriptor guest machine 62 != expected 183')
        self.assertFalse((self.out / 'worker' / 'chrix-kernel.dll').exists())

    # --- host PE validation ------------------------------------------------

    def test_host_pe_validation_negative_cases(self):
        valid = make_guest_kernel(machine=62)
        cases = {
            'not-pe.dll': (b'NOPE' + bytes(0x60), 'not an MZ PE image'),
            'bad-signature.dll': (patch_bytes(valid, PE_OFFSET, b'PX\0\0'), 'missing PE signature'),
            'arm64-host.dll': (make_guest_kernel(machine=62, host_machine=0xAA64),
                               'host PE is not x64 (machine 0xaa64)'),
            'pe32.dll': (make_guest_kernel(machine=62, opt_magic=0x10B), 'host PE is not PE32+'),
            'short-header.dll': (valid[:0x90], 'PE header out of range'),
            'no-sections.dll': (make_guest_kernel(machine=62, sections=[]), 'PE has no sections'),
            'tiny.dll': (b'MZ', 'too small for a PE image'),
        }
        for name, (data, needle) in cases.items():
            with self.subTest(fixture=name):
                out = self.tmp / ('out-' + name)
                result = self.run_gate(kernel=self.fixture(name, data), out=out)
                self.assert_failed(result, 'x64/chrix-kernel.dll',
                                   'not a valid amd64 guest kernel', needle)
                self.assertFalse((out / 'x64' / 'chrix-kernel.dll').exists())

    # --- dedicated .chrix section -----------------------------------------

    def test_descriptor_must_live_in_dedicated_chrix_section(self):
        blank = bytes(136)
        valid_desc = descriptor_bytes(machine=62)
        cases = {}

        cases['no-chrix-section.dll'] = (
            make_guest_kernel(machine=62, sections=[('.g101', CHRIX_VSIZE, CHRIX_RVA, CHRIX_RAW_SIZE, CHRIX_RAW)]),
            'missing dedicated .chrix descriptor section')
        # Descriptor bytes exist only in a later section; `.chrix` itself is blank.
        elsewhere = make_guest_kernel(machine=62, descriptor=blank, sections=[
            ('.chrix', CHRIX_VSIZE, CHRIX_RVA, CHRIX_RAW_SIZE, CHRIX_RAW),
            ('.data', 0x1000, 0x2000, CHRIX_RAW_SIZE, 0x600),
        ])
        elsewhere = patch_bytes(elsewhere, 0x600, valid_desc)
        cases['magic-elsewhere.dll'] = (elsewhere, 'missing CHRXG1 descriptor tag in .chrix')
        # Valid descriptor appended outside any section and blanked inside `.chrix`.
        appended = patch_bytes(make_guest_kernel(machine=62), CHRIX_RAW, blank) + valid_desc
        cases['magic-appended.dll'] = (appended, 'missing CHRXG1 descriptor tag in .chrix')
        cases['chrix-second.dll'] = (
            make_guest_kernel(machine=62, sections=[
                ('.g101', CHRIX_VSIZE, CHRIX_RVA, CHRIX_RAW_SIZE, CHRIX_RAW),
                ('.chrix', CHRIX_VSIZE, 0x2000, CHRIX_RAW_SIZE, 0x600),
            ]),
            'descriptor .chrix section is not first (index 1)')
        cases['chrix-duplicate.dll'] = (
            make_guest_kernel(machine=62, sections=[
                ('.chrix', CHRIX_VSIZE, CHRIX_RVA, CHRIX_RAW_SIZE, CHRIX_RAW),
                ('.chrix', CHRIX_VSIZE, CHRIX_RVA, CHRIX_RAW_SIZE, 0x600),
            ]),
            'duplicate .chrix sections (2)')
        cases['chrix-wrong-rva.dll'] = (
            make_guest_kernel(machine=62, sections=[
                ('.chrix', CHRIX_VSIZE, 0x2000, CHRIX_RAW_SIZE, CHRIX_RAW)]),
            'descriptor .chrix section RVA is 0x2000, expected 0x1000')
        cases['chrix-too-small.dll'] = (
            make_guest_kernel(machine=62, sections=[
                ('.chrix', 0x80, CHRIX_RVA, 0x80, CHRIX_RAW)]),
            'descriptor .chrix section smaller than 136 bytes')
        cases['chrix-truncated.dll'] = (
            make_guest_kernel(machine=62, size=0x500),
            'descriptor .chrix raw data out of range')
        cases['chrix-null-rawptr.dll'] = (
            make_guest_kernel(machine=62, sections=[
                ('.chrix', CHRIX_VSIZE, CHRIX_RVA, CHRIX_RAW_SIZE, 0)]),
            'descriptor .chrix raw data out of range')
        cases['chrix-lowercase.dll'] = (
            make_guest_kernel(machine=62, sections=[
                ('.CHRIX', CHRIX_VSIZE, CHRIX_RVA, CHRIX_RAW_SIZE, CHRIX_RAW)]),
            'missing dedicated .chrix descriptor section')

        for name, (data, needle) in cases.items():
            with self.subTest(fixture=name):
                out = self.tmp / ('out-' + name)
                result = self.run_gate(kernel=self.fixture(name, data), out=out)
                self.assert_failed(result, 'x64/chrix-kernel.dll',
                                   'not a valid amd64 guest kernel', needle)
                self.assertFalse((out / 'x64' / 'chrix-kernel.dll').exists())

    # --- descriptor field validation --------------------------------------

    def test_descriptor_fields_are_checked(self):
        cases = {
            'bad-tag.dll': (make_guest_kernel(machine=62, tag=b'CHRXG0\0\0'),
                            'missing CHRXG1 descriptor tag in .chrix'),
            'zero-tag.dll': (make_guest_kernel(machine=62, tag=bytes(8)),
                             'missing CHRXG1 descriptor tag in .chrix'),
            'bad-hook-magic.dll': (make_guest_kernel(machine=62, hook_magic=0x1234),
                                   'missing CHRXG1 hook magic at +112'),
            'wrong-version.dll': (make_guest_kernel(machine=62, version=2),
                                  'descriptor ABI version 2 != 1'),
            'zero-version.dll': (make_guest_kernel(machine=62, version=0),
                                 'descriptor ABI version 0 != 1'),
            'unknown-machine.dll': (make_guest_kernel(machine=999),
                                    'descriptor guest machine 999 != expected 62'),
        }
        for name, (data, needle) in cases.items():
            with self.subTest(fixture=name):
                out = self.tmp / ('out-' + name)
                result = self.run_gate(kernel=self.fixture(name, data), out=out)
                self.assert_failed(result, 'x64/chrix-kernel.dll',
                                   'not a valid amd64 guest kernel', needle)
                self.assertFalse((out / 'x64' / 'chrix-kernel.dll').exists())

    def test_valid_synthetic_amd64_kernel_passes_alone(self):
        fixture = self.fixture('amd64-ok.dll', make_guest_kernel(machine=62))
        result = self.run_gate(kernel=fixture)
        self.assert_passed(result)
        self.assertIn('kernel amd64 <-', result.stdout)
        self.assertIn('[optional] worker/chrix-kernel.dll: missing', result.stdout)
        self.assertEqual(self.output_files(), ['x64/chrix-kernel.dll'])
        self.assertEqual((self.out / 'x64' / 'chrix-kernel.dll').read_bytes(), fixture.read_bytes())

    # --- existing destination checks ---------------------------------------

    def test_valid_existing_destinations_are_kept(self):
        amd_dest = self.out / 'x64' / 'chrix-kernel.dll'
        arm_dest = self.out / 'worker' / 'chrix-kernel.dll'
        amd_dest.parent.mkdir(parents=True)
        arm_dest.parent.mkdir(parents=True)
        amd_bytes = make_guest_kernel(machine=62)
        arm_bytes = make_guest_kernel(machine=183)
        amd_dest.write_bytes(amd_bytes)
        arm_dest.write_bytes(arm_bytes)

        result = self.run_gate(kernel=self.missing)
        self.assert_passed(result)
        self.assertIn('kernel amd64 kept', result.stdout)
        self.assertIn('kernel arm64 kept', result.stdout)
        self.assertEqual(amd_dest.read_bytes(), amd_bytes)
        self.assertEqual(arm_dest.read_bytes(), arm_bytes)

    def test_invalid_existing_amd64_destination_fails(self):
        amd_dest = self.out / 'x64' / 'chrix-kernel.dll'
        amd_dest.parent.mkdir(parents=True)
        bad = make_guest_kernel(machine=183)  # arm64 descriptor in the amd64 slot
        amd_dest.write_bytes(bad)
        result = self.run_gate(kernel=self.missing)
        self.assert_failed(result, 'x64/chrix-kernel.dll',
                           'existing destination is not a valid amd64 guest kernel',
                           'descriptor guest machine 183 != expected 62',
                           'missing required runtime components: x64/chrix-kernel.dll')
        self.assertEqual(amd_dest.read_bytes(), bad, 'invalid destination must not be replaced')

    def test_invalid_existing_arm64_destination_fails(self):
        amd_fixture = self.fixture('amd64-ok.dll', make_guest_kernel(machine=62))
        arm_dest = self.out / 'worker' / 'chrix-kernel.dll'
        arm_dest.parent.mkdir(parents=True)
        bad = b'not a PE kernel at all' + bytes(0x40)
        arm_dest.write_bytes(bad)
        result = self.run_gate(kernel=amd_fixture)
        self.assert_failed(result, 'worker/chrix-kernel.dll',
                           'existing destination is not a valid arm64 guest kernel',
                           'not an MZ PE image',
                           'missing required runtime components: worker/chrix-kernel.dll')
        self.assertEqual(arm_dest.read_bytes(), bad)
        self.assertTrue((self.out / 'x64' / 'chrix-kernel.dll').is_file())

    def test_missing_amd64_kernel_without_destination_fails(self):
        result = self.run_gate(kernel=self.missing)
        self.assert_failed(result, 'x64/chrix-kernel.dll', 'missing (looked at',
                           'missing required runtime components: x64/chrix-kernel.dll')
        self.assertFalse((self.out / 'x64' / 'chrix-kernel.dll').exists())

    def test_explicit_missing_arm64_kernel_fails(self):
        amd_fixture = self.fixture('amd64-ok.dll', make_guest_kernel(machine=62))
        result = self.run_gate(kernel=amd_fixture, arm64=self.missing)
        self.assert_failed(result, 'worker/chrix-kernel.dll', 'missing (looked at',
                           'missing required runtime components: worker/chrix-kernel.dll')
        self.assertTrue((self.out / 'x64' / 'chrix-kernel.dll').is_file())
        self.assertFalse((self.out / 'worker' / 'chrix-kernel.dll').exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
