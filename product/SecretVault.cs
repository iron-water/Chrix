// SPDX-License-Identifier: GPL-2.0-or-later
// Host-only DPAPI-protected secret store for F2.2 Secret-Injecting Egress Proxy.
// Real secret bytes stay strictly inside the host Broker process (never serialized in plaintext,
// never passed via argv, never shared with AppContainer Worker or guest).
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Chrix.Product;

internal static class SecretVault
{
    const uint CryptProtectUiForbidden = 0x01;
    const int MaxSecretBytes = 16 * 1024;
    static readonly byte[] VaultEntropy = "chrix-dpapi-secret-vault-v1"u8.ToArray();
    static readonly Regex NameRx = new("^[A-Za-z][A-Za-z0-9._-]{0,63}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    [StructLayout(LayoutKind.Sequential)]
    struct DataBlob
    {
        internal int cbData;
        internal nint pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern bool CryptProtectData(ref DataBlob dataIn, string? description, ref DataBlob optionalEntropy, nint reserved, nint promptStruct, uint flags, out DataBlob dataOut);

    [DllImport("crypt32.dll", SetLastError = true, ExactSpelling = true)]
    static extern bool CryptUnprotectData(ref DataBlob dataIn, nint descriptionOut, ref DataBlob optionalEntropy, nint reserved, nint promptStruct, uint flags, out DataBlob dataOut);

    [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
    static extern nint LocalFree(nint hMem);

    sealed record VaultEntry(string Name, string DpapiBase64, string Sha256Prefix, string UpdatedUtc);
    sealed record VaultFile(int Version, Dictionary<string, VaultEntry> Entries);

    static string VaultDir => Path.Combine(Workspace.Home, ".secrets");
    static string VaultPath => Path.Combine(VaultDir, "vault.json");

    internal static string ValidateName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || !NameRx.IsMatch(name))
            throw new ArgumentException("secret name must match ^[A-Za-z][A-Za-z0-9._-]{0,63}$");
        return name;
    }

    static void ZeroAndFreeHGlobal(nint ptr, int len)
    {
        if (ptr == 0) return;
        try
        {
            if (len > 0)
            {
                byte[] zeros = new byte[Math.Min(len, 4096)];
                int off = 0;
                while (off < len)
                {
                    int n = Math.Min(zeros.Length, len - off);
                    Marshal.Copy(zeros, 0, ptr + off, n);
                    off += n;
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }
    }

    static void ZeroAndLocalFree(nint ptr, int len)
    {
        if (ptr == 0) return;
        try
        {
            if (len > 0)
            {
                byte[] zeros = new byte[Math.Min(len, 4096)];
                int off = 0;
                while (off < len)
                {
                    int n = Math.Min(zeros.Length, len - off);
                    Marshal.Copy(zeros, 0, ptr + off, n);
                    off += n;
                }
            }
        }
        finally
        {
            LocalFree(ptr);
        }
    }

    internal static byte[] ProtectDpapi(byte[] plaintext)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("DPAPI secret vault requires Windows");
        if (plaintext.Length is <= 0 or > MaxSecretBytes)
            throw new ArgumentException($"secret length must be 1..{MaxSecretBytes} bytes");

        nint inPtr = 0, entPtr = 0;
        DataBlob outBlob = default;
        try
        {
            inPtr = Marshal.AllocHGlobal(plaintext.Length);
            Marshal.Copy(plaintext, 0, inPtr, plaintext.Length);
            entPtr = Marshal.AllocHGlobal(VaultEntropy.Length);
            Marshal.Copy(VaultEntropy, 0, entPtr, VaultEntropy.Length);
            var inBlob = new DataBlob { cbData = plaintext.Length, pbData = inPtr };
            var entBlob = new DataBlob { cbData = VaultEntropy.Length, pbData = entPtr };
            if (!CryptProtectData(ref inBlob, "chrix-secret-v1", ref entBlob, 0, 0, CryptProtectUiForbidden, out outBlob))
                throw new IOException("DPAPI CryptProtectData failed: Win32=" + Marshal.GetLastWin32Error());
            byte[] cipher = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, cipher, 0, outBlob.cbData);
            return cipher;
        }
        finally
        {
            ZeroAndFreeHGlobal(inPtr, plaintext.Length);
            ZeroAndFreeHGlobal(entPtr, VaultEntropy.Length);
            ZeroAndLocalFree(outBlob.pbData, outBlob.cbData);
        }
    }

    internal static byte[] UnprotectDpapi(byte[] ciphertext)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("DPAPI secret vault requires Windows");
        if (ciphertext.Length is <= 0 or > 128 * 1024)
            throw new InvalidDataException("invalid DPAPI secret payload length");

        nint inPtr = 0, entPtr = 0;
        DataBlob outBlob = default;
        try
        {
            inPtr = Marshal.AllocHGlobal(ciphertext.Length);
            Marshal.Copy(ciphertext, 0, inPtr, ciphertext.Length);
            entPtr = Marshal.AllocHGlobal(VaultEntropy.Length);
            Marshal.Copy(VaultEntropy, 0, entPtr, VaultEntropy.Length);
            var inBlob = new DataBlob { cbData = ciphertext.Length, pbData = inPtr };
            var entBlob = new DataBlob { cbData = VaultEntropy.Length, pbData = entPtr };
            if (!CryptUnprotectData(ref inBlob, 0, ref entBlob, 0, 0, CryptProtectUiForbidden, out outBlob))
                throw new IOException("DPAPI CryptUnprotectData failed: Win32=" + Marshal.GetLastWin32Error());
            if (outBlob.cbData is <= 0 or > MaxSecretBytes)
                throw new InvalidDataException("decrypted secret size out of bounds");
            byte[] plain = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, plain, 0, outBlob.cbData);
            return plain;
        }
        finally
        {
            ZeroAndFreeHGlobal(inPtr, ciphertext.Length);
            ZeroAndFreeHGlobal(entPtr, VaultEntropy.Length);
            ZeroAndLocalFree(outBlob.pbData, outBlob.cbData);
        }
    }

    static VaultFile LoadVault()
    {
        if (!File.Exists(VaultPath))
            return new VaultFile(1, new Dictionary<string, VaultEntry>(StringComparer.Ordinal));
        if (File.GetAttributes(VaultPath).HasFlag(FileAttributes.ReparsePoint))
            throw new IOException("secret vault cannot be a reparse point");
        using var fs = File.OpenRead(VaultPath);
        if (fs.Length > 1024 * 1024)
            throw new InvalidDataException("secret vault exceeds size limit");
        var v = JsonSerializer.Deserialize<VaultFile>(fs) ?? throw new InvalidDataException("corrupt secret vault");
        if (v.Version != 1 || v.Entries == null)
            throw new InvalidDataException("incompatible secret vault version");
        return new VaultFile(1, new Dictionary<string, VaultEntry>(v.Entries, StringComparer.Ordinal));
    }

    static void LockDownPrivateFile(string path)
    {
        if (!OperatingSystem.IsWindows() || !File.Exists(path)) return;
        using var identity = WindowsIdentity.GetCurrent();
        var user = identity.User ?? throw new IOException("cannot resolve the current user SID");
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(security);
    }

    static void SaveVault(VaultFile v)
    {
        Directory.CreateDirectory(VaultDir);
        string tmp = VaultPath + "." + Guid.NewGuid().ToString("N") + ".part";
        try
        {
            byte[] data = JsonSerializer.SerializeToUtf8Bytes(v, Workspace.Json);
            using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(data);
                fs.Flush(true);
            }
            LockDownPrivateFile(tmp);
            File.Move(tmp, VaultPath, true);
            LockDownPrivateFile(VaultPath);
        }
        finally
        {
            if (File.Exists(tmp)) File.Delete(tmp);
        }
    }

    internal static object SetSecret(string name, byte[] secretBytes)
    {
        ValidateName(name);
        if (secretBytes.Length == 0 || secretBytes.Length > MaxSecretBytes)
            throw new ArgumentException($"secret must be 1..{MaxSecretBytes} bytes");
        foreach (byte b in secretBytes)
            if (b is 0 or (byte)'\r' or (byte)'\n')
                throw new ArgumentException("secret cannot contain NUL or CR/LF characters");

        string prefix = Convert.ToHexStringLower(SHA256.HashData(secretBytes))[..8];
        byte[] cipher = ProtectDpapi(secretBytes);
        string now = DateTime.UtcNow.ToString("O");
        var vault = LoadVault();
        vault.Entries[name] = new VaultEntry(name, Convert.ToBase64String(cipher), prefix, now);
        SaveVault(vault);
        return new { name, dpapiProtected = true, sha256Prefix = prefix, updatedUtc = now, vaultPath = VaultPath };
    }

    internal static byte[] ReadSecretBytes(string name)
    {
        ValidateName(name);
        var vault = LoadVault();
        if (!vault.Entries.TryGetValue(name, out var entry))
            throw new KeyNotFoundException($"secret '{name}' not found in host DPAPI vault");
        byte[] cipher = Convert.FromBase64String(entry.DpapiBase64);
        byte[] plain = UnprotectDpapi(cipher);
        foreach (byte b in plain)
        {
            if (b is 0 or (byte)'\r' or (byte)'\n')
            {
                CryptographicOperations.ZeroMemory(plain);
                throw new InvalidDataException($"secret '{name}' contains disallowed control bytes");
            }
        }
        return plain;
    }

    internal static object ListSecrets()
    {
        var vault = LoadVault();
        var items = vault.Entries.Values
            .OrderBy(e => e.Name, StringComparer.Ordinal)
            .Select(e => new { name = e.Name, dpapiProtected = true, sha256Prefix = e.Sha256Prefix, updatedUtc = e.UpdatedUtc })
            .ToArray();
        return new { secrets = items, vaultPath = VaultPath };
    }

    internal static object RemoveSecret(string name)
    {
        ValidateName(name);
        var vault = LoadVault();
        bool removed = vault.Entries.Remove(name);
        if (removed) SaveVault(vault);
        return new { name, removed };
    }

    internal static object CheckSecret(string name)
    {
        byte[] plain = ReadSecretBytes(name);
        try
        {
            return new { name, present = true, ok = true, dpapiProtected = true, length = plain.Length };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    internal static int Cli(string[] a)
    {
        if (a.Length < 2)
            throw new ArgumentException("secret set NAME (--from-env VAR | --stdin) | secret list | secret remove NAME | secret check NAME");
        int Emit(object o) { Console.WriteLine(JsonSerializer.Serialize(o, Workspace.Json)); return 0; }
        switch (a[1])
        {
            case "list" when a.Length == 2:
                return Emit(ListSecrets());
            case "remove" when a.Length == 3:
                return Emit(RemoveSecret(a[2]));
            case "check" when a.Length == 3:
                return Emit(CheckSecret(a[2]));
            case "set" when a.Length is 4 or 5:
            {
                string name = ValidateName(a[2]);
                byte[]? secretBytes = null;
                try
                {
                    if (a.Length == 5 && a[3] == "--from-env")
                    {
                        string? raw = Environment.GetEnvironmentVariable(a[4]);
                        if (string.IsNullOrEmpty(raw))
                            throw new ArgumentException($"host environment variable '{a[4]}' is empty or unset");
                        secretBytes = Encoding.UTF8.GetBytes(raw);
                    }
                    else if (a.Length == 4 && a[3] == "--stdin")
                    {
                        using var ms = new MemoryStream();
                        using var stdin = Console.OpenStandardInput();
                        byte[] buf = new byte[4096];
                        int total = 0;
                        while (true)
                        {
                            int n = stdin.Read(buf, 0, buf.Length);
                            if (n == 0) break;
                            total += n;
                            if (total > MaxSecretBytes + 2)
                                throw new ArgumentException($"secret exceeds {MaxSecretBytes} bytes");
                            ms.Write(buf, 0, n);
                        }
                        CryptographicOperations.ZeroMemory(buf);
                        byte[] rawBytes = ms.ToArray();
                        int end = rawBytes.Length;
                        while (end > 0 && (rawBytes[end - 1] == (byte)'\n' || rawBytes[end - 1] == (byte)'\r')) end--;
                        secretBytes = new byte[end];
                        Buffer.BlockCopy(rawBytes, 0, secretBytes, 0, end);
                        CryptographicOperations.ZeroMemory(rawBytes);
                    }
                    else
                    {
                        throw new ArgumentException("secret set NAME requires --from-env VAR or --stdin (never pass plaintext secrets as CLI arguments)");
                    }
                    return Emit(SetSecret(name, secretBytes));
                }
                finally
                {
                    if (secretBytes != null) CryptographicOperations.ZeroMemory(secretBytes);
                }
            }
            default:
                throw new ArgumentException("unknown secret action: " + a[1]);
        }
    }
}
