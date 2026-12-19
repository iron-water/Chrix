// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.AccessControl;
using System.Security.Principal;

internal static partial class Program
{
    static void SizeArgs(BinaryWriter w, uint fid, ulong size, uint valid = 8)
    {
        w.Write(fid); w.Write(valid); w.Write(0u); w.Write(0u); w.Write(0u); w.Write(size);
        for (int i = 0; i < 4; ++i) w.Write(0UL);
    }
    static void Resize(Client c, uint fid, ulong size, uint error = 0, uint valid = 8) =>
        c.Call(26, w => SizeArgs(w, fid, size, valid), error: error);

    static void LengthEdits(string run)
    {
        string root = Directory.CreateDirectory(Path.Join(run, "length-edits")).FullName, path = Path.Join(root, "draft");
        byte[] original = [65, 0, 66, 255, 67]; File.WriteAllBytes(path, original);
        using var c = new Client(root, true); c.Attach(); var q = c.Walk(1, 2, "draft");
        Resize(c, 2, 3); c.Open(2, 2); Resize(c, 2, 6, valid: 8|32|64);
        byte[] grown = [65, 0, 66, 0, 0, 0]; ReadExact(c, 2, grown);
        Check(HostRead(path).SequenceEqual(grown) && c.Attr(2).Item1 == q, "resize: prefix, zero fill and qid");
        Resize(c, 2, ulong.MaxValue, 27); Resize(c, 1, 0, 21); Resize(c, 99, 0, 9);
        foreach (uint mask in new uint[] { 0, 1, 8|2, 8|16, 8|32|256, 0x80000008 }) Resize(c, 2, 0, 95, mask);
        c.Call(26, w => { SizeArgs(w, 2, 0); w.Write((byte)1); }, error: 22);
        c.Call(26, w => { w.Write(2u); w.Write(8u); w.Write(new byte[43]); }, error: 22);
        using (var ro = new Client(root, false)) { ro.Attach(); ro.Walk(1, 2, "draft"); Resize(ro, 2, 0, 30); }
        c.Open(2, 0); Resize(c, 2, 0, 9); c.Clunk(2); c.Walk(1, 2, "draft");
        using (var lockFile = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read)) Resize(c, 2, 0, 13);
        var attr = File.GetAttributes(path); File.SetAttributes(path, attr | FileAttributes.ReadOnly);
        try { Resize(c, 2, 0, 13); } finally { File.SetAttributes(path, attr); }
        Check(HostRead(path).SequenceEqual(grown) && c.Attr(2).Item1 == q, "refused size changed file or fid");
        Resize(c, 2, 0); Check(HostRead(path).Length == 0, "resize to zero");
        Console.WriteLine("PASS Tsetattr length: existing walked/open file, shrink/grow/zero, stable QID; bad frames/masks, RO, access and sharing refusals preserve bytes");
    }

    static void RenameArgs(BinaryWriter w, uint from, string oldName, uint to, string newName)
    { w.Write(from); Str(w, oldName); w.Write(to); Str(w, newName); }
    static void Rename(Client c, uint from, string oldName, uint to, string newName, uint error = 0) =>
        c.Call(74, w => RenameArgs(w, from, oldName, to, newName), error: error);

    static void EditorSave(string run)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        string root = Directory.CreateDirectory(Path.Join(run, "editor")).FullName;
        string temp = Path.Join(root, "save.tmp"), dest = Path.Join(root, "draft");
        byte[] original = [1, 2, 3, 0, 255], edited = [255, 65, 0, 66]; File.WriteAllBytes(dest, original);
        using var c = new Client(root, true); c.Attach(); var old = c.Walk(1, 2, "draft");
        c.Call(110, w => WalkArgs(w, 1, 3), r => Check(r.ReadUInt16() == 0, "save clone"));
        c.Call(14, w => CreateArgs(w, 3, "save.tmp"), r => { ReadQid(r); r.ReadUInt32(); });
        c.Call(118, w => WriteArgs(w, 3, 0, (uint)edited.Length, edited), r => Check(r.ReadUInt32() == edited.Length, "temporary bytes"));
        c.Call(50, w => { w.Write(3u); w.Write(0u); }); c.Clunk(3); var moved = c.Walk(1, 3, "save.tmp");
        using var observer = new Client(root, false); observer.Attach(); observer.Walk(1, 2, "draft");
        void Unchanged() => Check(HostRead(dest).SequenceEqual(original) && HostRead(temp).SequenceEqual(edited)
            && c.Attr(2).Item1 == old && c.Attr(3).Item1 == moved, "rejected save changed an entry, bytes or fid");
        Rename(observer, 1, "save.tmp", 1, "draft", 30); Unchanged();
        c.Call(74, w => { RenameArgs(w, 1, "save.tmp", 1, "draft"); w.Write((byte)0); }, error: 22); Unchanged();
        c.Call(74, w => { w.Write(1u); Str(w, "save.tmp"); w.Write(1u); w.Write((ushort)4); }, error: 22); Unchanged();
        Rename(c, 1, "save.tmp", 1, "..", 22); Rename(c, 1, "save.tmp", 2, "draft", 20);
        Rename(c, 1, "missing", 1, "draft", 2); Unchanged();
        File.SetAttributes(dest, FileAttributes.ReadOnly); try { Rename(c, 1, "save.tmp", 1, "draft", 13); } finally { File.SetAttributes(dest, FileAttributes.Normal); }
        Unchanged();
        // ACL refusals use an independent target: in a 0o700 directory Windows turns the restored
        // explicit ACEs of the real draft into inherited ones, which would leave it with a policy
        // different from save.tmp and break the normal save below for a fixture reason, not a product one.
        string blocked = Path.Join(root, "blocked"); File.WriteAllBytes(blocked, original);
        var bi = new FileInfo(blocked); var different = bi.GetAccessControl();
        different.SetAccessRuleProtection(true, true); bi.SetAccessControl(different); // different DACL even with effective write access
        Rename(c, 1, "save.tmp", 1, "blocked", 13); Unchanged();
        Check(HostRead(blocked).SequenceEqual(original), "ACL mismatch changed the independent target");
        File.Delete(blocked);
        File.WriteAllBytes(blocked, original); bi = new FileInfo(blocked);
        var denied = bi.GetAccessControl(); denied.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.WriteData, AccessControlType.Deny));
        bi.SetAccessControl(denied);
        Rename(c, 1, "save.tmp", 1, "blocked", 13); Unchanged();
        Check(HostRead(blocked).SequenceEqual(original), "denied write changed the independent target");
        File.Delete(blocked);
        File.WriteAllText(dest+":marker", "keep"); try { Rename(c, 1, "save.tmp", 1, "draft", 95); Unchanged(); } finally { File.Delete(dest+":marker"); }
        using (var busy = File.Open(dest, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)) { Rename(c, 1, "save.tmp", 1, "draft", 16); Unchanged(); }
        c.Open(2, 0); Rename(c, 1, "save.tmp", 1, "draft", 16); ReadExact(c, 2, original); c.Clunk(2); c.Walk(1, 2, "draft");
        c.Open(3, 2); Rename(c, 1, "save.tmp", 1, "draft", 16); ReadExact(c, 3, edited); c.Clunk(3); c.Walk(1, 3, "save.tmp");
        Rename(c, 1, "save.tmp", 1, "draft");
        Check(Directory.GetFileSystemEntries(root).SequenceEqual(new[] { dest }) && HostRead(dest).SequenceEqual(edited), "host replacement");
        c.Attr(2, 116); c.Clunk(2); observer.Attr(2, 116); observer.Clunk(2);
        Check(c.Walk(1, 2, "draft") == moved && c.List(1).Single().Id == moved && moved != old, "replacement QID");
        c.Open(3, 0); ReadExact(c, 3, edited); c.Clunk(3); // an unopened source fid followed its object
        File.WriteAllBytes(temp, original); var reused = c.Walk(1, 3, "save.tmp"); Check(reused != old && reused != moved, "recycled QID");
        c.Mkdir(1, "sub"); c.Walk(1, 4, "sub"); Rename(c, 1, "save.tmp", 1, "sub", 21); Rename(c, 1, "sub", 1, "draft", 21);
        Rename(c, 1, "save.tmp", 4, "new"); Check(!File.Exists(temp) && HostRead(Path.Join(root, "sub/new")).SequenceEqual(original)
            && c.Walk(4, 5, "new") == reused && c.Attr(3).Item1 == reused, "rename to vacant name across directories");
        // Deny adding a name in the destination directory, not writing/deleting the existing
        // destination file. Even a failure during the staged move must leave BOTH entries intact.
        var sub = new DirectoryInfo(Path.Join(root, "sub")); var oldAcl = sub.GetAccessControl().GetSecurityDescriptorBinaryForm();
        var noAdd = sub.GetAccessControl(); noAdd.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.CreateFiles, AccessControlType.Deny));
        sub.SetAccessControl(noAdd);
        try { Rename(c, 1, "draft", 4, "new", 13);
            Check(HostRead(dest).SequenceEqual(edited) && HostRead(Path.Join(sub.FullName, "new")).SequenceEqual(original)
                && c.Attr(2).Item1 == moved && c.Attr(5).Item1 == reused, "denied destination add changed live namespace/fids");
        } finally { var reset = new DirectorySecurity(); reset.SetSecurityDescriptorBinaryForm(oldAcl, AccessControlSections.Access); sub.SetAccessControl(reset); }
        using (var revoked = new Client(root, true)) { revoked.Attach(); revoked.Dispose(); Rename(revoked, 1, "draft", 1, "revoked", 13); }
        Check(File.Exists(dest) && !File.Exists(Path.Join(root, "revoked")), "rename after revoke");
        string retired = Path.GetFullPath("old-sub", root);
        Check(Path.GetDirectoryName(sub.FullName) == root && Path.GetDirectoryName(retired) == root, "fixture bounds");
        Directory.Move(sub.FullName, retired); Directory.CreateDirectory(sub.FullName); File.WriteAllText(Path.Join(sub.FullName, "new"), "different");
        Rename(c, 1, "draft", 4, "new", 116); Check(File.ReadAllText(Path.Join(sub.FullName, "new")) == "different" && HostRead(dest).SequenceEqual(edited)
            && HostRead(Path.Join(retired, "new")).SequenceEqual(original), "substituted directory inherited its old fid");

        using var links = new Client(Path.Join(run, "share"), true); links.Attach();
        foreach (var bad in new[] { "alias", "junction" }) { Rename(links, 1, "regular", 1, bad, 13); Rename(links, 1, bad, 1, "regular", 13); }
        Check(File.ReadAllText(Path.Join(run, "share/regular")) == "original" && File.ReadAllText(Path.Join(run, "outside/witness")) == "unchanged", "link collision");
        Console.WriteLine("PASS Trenameat: replacement and vacant cross-directory rename, stable source/stale target fids; RO, ACL, streams, links, locks and malformed requests preserve originals");
    }
}
