// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Text;
using Chrix.Devices;

namespace Chrix.Product;

// A single virtio mount tag serves opaque, run-local export names (9P aname).
// The guest never supplies or resolves a host path. Fids are global to this device;
// requests referring to two fids must not be dispatched across different roots.
internal sealed class EngineShares(string prefix, Func<EngineMount, string?, LiveGrants.ShareBinding> admit,
    Func<string, bool> revoke, Func<string[], Outcome> guest) : IDisposable
{
    internal EngineShares(Instance machine, Func<string[], Outcome> guest) : this(EnginePolicy.SharePrefix,
        (mount, reference) => LiveGrants.OpenEngineShare(machine, mount, reference),
        reference => LiveGrants.RevokeEngineShare(machine, reference), guest) { }
    const int MaxExports = 64, MaxFids = 4096;
    sealed record Export(EngineMount Mount, string Reference, NinePShare Server);
    readonly object gate = new();
    readonly Dictionary<string, Export> exports = new(StringComparer.Ordinal);
    readonly Dictionary<uint, Export> fids = [];
    byte[]? version;
    bool disposed;

    internal EngineShare Open(EngineMount mount)
    {
        LiveGrants.ShareBinding approval;
        try { approval = admit(mount, null); }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException or InvalidOperationException)
        { throw new EngineHttpFault(403, "Windows path or access mode does not match an active Engine share approval"); }
        string id = Guid.NewGuid().ToString("N"), path = prefix + id;
        lock (gate)
        {
            if (disposed || exports.Count >= MaxExports) throw new EngineHttpFault(409, "no Engine share slot is available");
            var share = new NinePShare(approval.HostPath, !mount.ReadOnly, false);
            try
            {
                var root = approval.Reference.RootIdentity;
                share.ValidateGrantRoot(root.VolumeSerial, root.FileId);
                if (version != null && share.Serve(version)[4] != 101) throw new IOException("Docker 9P negotiation failed");
                exports.Add(id, new(mount, approval.Reference.GrantRef, share));
            }
            catch { share.Dispose(); throw; }
        }
        try
        {
            CheckedGuest("mount", id, mount.ReadOnly ? "ro" : "rw");
            return new(mount, approval.Reference.GrantRef, path);
        }
        catch
        {
            Discard(id);
            TryUnmount(id);
            throw;
        }
    }

    string Id(EngineShare share)
    {
        if (!share.GuestPath.StartsWith(prefix, StringComparison.Ordinal) || !LiveGrants.ValidId(share.GuestPath[prefix.Length..]))
            throw new EngineHttpFault(403, "invalid Docker share alias");
        return share.GuestPath[prefix.Length..];
    }

    void CheckedGuest(params string[] args)
    {
        if (guest(args).Exit != 0) throw new EngineHttpFault(503, "guest could not prepare or verify its 9P mount");
    }
    void TryUnmount(string id)
    {
        try { CheckedGuest("unmount", id); }
        catch (Exception e) when (e is IOException or InvalidOperationException or OperationCanceledException) { }
    }
    Export? Discard(string id)
    {
        lock (gate)
        {
            if (!exports.Remove(id, out var entry)) return null;
            foreach (uint f in fids.Where(kv => kv.Value == entry).Select(kv => kv.Key).ToArray()) fids.Remove(f);
            entry.Server.Dispose();
            return entry;
        }
    }

    internal void Check(EngineShare supplied)
    {
        string id = Id(supplied);
        lock (gate)
        {
            if (!exports.TryGetValue(id, out var e) || e.Reference != supplied.GrantRef || e.Mount != supplied.Mount)
                throw new EngineHttpFault(403, "Docker share alias is not active for this run");
        }
        try { _ = admit(supplied.Mount, supplied.GrantRef); }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException or InvalidOperationException)
        {
            Discard(id);
            TryUnmount(id);
            throw new EngineHttpFault(403, "Docker share root was revoked or replaced");
        }
        CheckedGuest("check", id);
    }

    internal void Release(EngineShare supplied)
    {
        string id = Id(supplied);
        lock (gate)
        {
            if (!exports.TryGetValue(id, out var e) || e.Reference != supplied.GrantRef || e.Mount != supplied.Mount) return;
            Discard(id);
        }
        TryUnmount(id);
    }

    internal bool Revoke(string reference)
    {
        string[] ids;
        lock (gate)
        {
            if (!revoke(reference)) return false;
            ids = exports.Where(kv => kv.Value.Reference == reference).Select(kv => kv.Key).ToArray();
            foreach (string id in ids) Discard(id);
        }
        foreach (string id in ids) TryUnmount(id);
        return true;
    }

    internal bool HasExports { get { lock (gate) return exports.Count != 0; } }

    static byte[] Error(byte[] p, byte errno) => [11, 0, 0, 0, 7, p.Length > 5 ? p[5] : (byte)0, p.Length > 6 ? p[6] : (byte)0, errno, 0, 0, 0];
    internal byte[] Serve(byte[] p)
    {
        lock (gate)
        {
            if (disposed || p.Length < 7 || BinaryPrimitives.ReadUInt32LittleEndian(p) != p.Length)
                return Error(p, 22); // RPC already bounded and checked the 7-byte header
            try
            {
                uint F(int pos) => BinaryPrimitives.ReadUInt32LittleEndian(p.AsSpan(pos));
                string Str(ref int pos)
                {
                    int count = BinaryPrimitives.ReadUInt16LittleEndian(p.AsSpan(pos));
                    pos += 2;
                    var result = Encoding.ASCII.GetString(p.AsSpan(pos, count));
                    pos += count;
                    return result;
                }
                byte type = p[4];
                if (type == 100)
                {
                    int pos = 11;
                    if (F(7) < 256 || Str(ref pos) != "9P2000.L" || pos != p.Length) return Error(p, 22);
                    fids.Clear();
                    foreach (var item in exports.Values) _ = item.Server.Serve(p);
                    version = (byte[])p.Clone();
                    var answer = (byte[])p.Clone();
                    answer[4] = 101;
                    BinaryPrimitives.WriteUInt32LittleEndian(answer.AsSpan(7), Math.Min(F(7), NinePShare.MaxMsize));
                    return answer;
                }
                if (version == null) return Error(p, 13);
                if (type == 108) return p.Length == 9 ? [7, 0, 0, 0, 109, p[5], p[6]] : Error(p, 22);
                uint fid = F(7);
                if (type == 104)
                {
                    int pos = 15;
                    _ = Str(ref pos);
                    string alias = Str(ref pos);
                    if (pos != p.Length - 4 || F(11) != uint.MaxValue || !exports.TryGetValue(alias, out var attach)) return Error(p, 13);
                    if (fids.Count >= MaxFids || fids.ContainsKey(fid)) return Error(p, 16);
                    var result = attach.Server.Serve(p);
                    if (result[4] == 105) fids.Add(fid, attach);
                    return result;
                }
                if (!fids.TryGetValue(fid, out var owner)) return Error(p, 9);
                uint other = type switch
                {
                    110 => F(11),
                    74 => RenameDestination(p),
                    _ => fid,
                };
                if (type is not (110 or 72) && (!fids.TryGetValue(other, out var dest) || dest != owner)) return Error(p, 18);
                if (type == 110 && other != fid && (fids.Count >= MaxFids || fids.ContainsKey(other))) return Error(p, 16);
                var reply = owner.Server.Serve(p);
                if (type == 120 && reply[4] == 121) fids.Remove(fid);
                if (type == 110 && reply[4] == 111 && other != fid &&
                    BinaryPrimitives.ReadUInt16LittleEndian(p.AsSpan(15)) == BinaryPrimitives.ReadUInt16LittleEndian(reply.AsSpan(7)))
                    fids.Add(other, owner);
                return reply;
            }
            catch (ArgumentOutOfRangeException) { return Error(p, 22); }
        }
    }

    // Trenameat: olddirfid[4], oldname[s], newdirfid[4], newname[s].
    static uint RenameDestination(byte[] p) => BinaryPrimitives.ReadUInt32LittleEndian(p.AsSpan(13 + BinaryPrimitives.ReadUInt16LittleEndian(p.AsSpan(11))));

    public void Dispose()
    {
        lock (gate)
        {
            if (disposed) return;
            disposed = true;
            foreach (string id in exports.Keys.ToArray()) Discard(id);
            fids.Clear();
        }
    }
}
