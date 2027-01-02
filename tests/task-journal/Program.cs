using System.Collections.Concurrent;
using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Chrix.Product;

internal static class Program
{
    static int passed, failed, skipped;
    static string testRoot = "";

    static int Main(string[] args)
    {
        if (args.Length > 0)
        {
            switch (args[0])
            {
                case "--probe": return Probe(args);
                case "--hold": return Hold(args);
                case "--admit": return AdmitChild(args);
            }
        }
        testRoot = Path.Combine(Path.GetTempPath(), "chrix-task-journal-tests-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(testRoot);
            Run("validate-id", ValidateIdTest);
            Run("state-persistence", StatePersistenceTest);
            Run("lock", LockTest);
            Run("replay-admit-complete", RequestFlowTest);
            Run("commit", CommitTest);
            Run("reconcile-restart", ReconcileRestartTest);
            Run("interrupted-files", InterruptedFilesTest);
            Run("digest", DigestTest);
            Run("path-protection", PathProtectionTest);
            Run("thread-lock", ThreadLockTest);
            Run("thread-instance", ThreadInstanceTest);
            Run("cross-process-lock", CrossProcessLockTest);
            Run("cross-process-interrupt", CrossProcessInterruptTest);
        }
        finally
        {
            TryDelete(testRoot);
        }
        Console.WriteLine($"passed={passed} failed={failed} skipped={skipped}");
        return failed == 0 ? 0 : 1;
    }

    static void Run(string name, Action test)
    {
        try
        {
            test();
            passed++;
            Console.WriteLine("PASS " + name);
        }
        catch (Exception e)
        {
            failed++;
            Console.WriteLine("FAIL " + name + ": " + e);
        }
    }

    static void Check(bool condition, string message)
    {
        if (!condition) throw new Exception("assertion failed: " + message);
    }

    static T Throws<T>(Action action, string what) where T : Exception
    {
        try
        {
            action();
        }
        catch (T e)
        {
            return e;
        }
        catch (Exception e)
        {
            throw new Exception($"{what}: expected {typeof(T).Name}, got {e.GetType().Name}: {e.Message}");
        }
        throw new Exception($"{what}: expected {typeof(T).Name}, nothing thrown");
    }

    static void Skip(string what)
    {
        skipped++;
        Console.WriteLine("SKIP " + what);
    }

    static JsonElement Json(string text)
    {
        using var document = JsonDocument.Parse(text);
        return document.RootElement.Clone();
    }

    // --- tests -----------------------------------------------------------

    static void ValidateIdTest()
    {
        foreach (string good in new[]
                 {
                     "a", "task-1", "Task_2.0", "0123456789abcdef0123456789abcdef", "a.b-c_d",
                     new string('a', 64),
                 })
            TaskJournal.ValidateId(good);
        string?[] bad =
        {
            null, "", " ", ".", "..", "../x", "a/b", "a\\b", ".a", "-a", "_a", "a.", "a ", "CON", "con",
            "Con.txt", "NUL", "PRN", "AUX", "COM1", "LPT9", "a:b", "a*b", "a?b", "a\0b", "任务",
            new string('a', 65), "a\nb", "a\tb",
        };
        foreach (string? value in bad)
            Throws<ArgumentException>(() => TaskJournal.ValidateId(value!), "ValidateId(" + (value ?? "null") + ")");
    }

    static void StatePersistenceTest()
    {
        string root = Path.Combine(testRoot, "state");
        string directory;
        using (var journal = TaskJournal.Open(root, "task-1"))
        {
            directory = journal.DirectoryPath;
            Check(directory == Path.Combine(root, "task-1"), "DirectoryPath is Path.Combine(root, taskId)");
            Check(Path.GetFileName(directory) == "task-1", "DirectoryPath ends with task id");
            Check(journal.State.Count == 0, "new task state is empty");
            Check(!journal.HasPending, "new task has no pending request");
            Check(journal.Replay("exec", "req", "digest") is null, "unknown replay returns null");

            journal.State["name"] = "demo";
            journal.State["nested"] = new JsonObject
            {
                ["n"] = 1.5, ["flag"] = true, ["none"] = null, ["text"] = "héllo 世界",
            };
            journal.State["list"] = new JsonArray(1, "two", false);
            journal.Save();
        }
        Check(Directory.Exists(directory), "journal directory persists");

        using (var journal = TaskJournal.Open(root, "task-1"))
        {
            Check((string?)journal.State["name"] == "demo", "state restored");
            Check(journal.State["nested"]!["flag"]!.GetValue<bool>(), "nested bool restored");
            Check(journal.State["nested"]!["none"] is null, "nested null restored");
            Check((string?)journal.State["nested"]!["text"] == "héllo 世界", "unicode restored");
            Check(journal.State["list"]!.AsArray().Count == 3, "array restored");
            Check((string?)journal.State["list"]![1] == "two", "array item restored");
        }

        using (var journal = TaskJournal.Open(root, "task-unsaved"))
        {
            journal.State["x"] = 1;
        }
        using (var journal = TaskJournal.Open(root, "task-unsaved"))
        {
            Check(journal.State.Count == 0, "unsaved state is not persisted");
        }

        string slashRoot = root + Path.DirectorySeparatorChar;
        using (var journal = TaskJournal.Open(slashRoot, "task-1"))
        {
            Check(journal.DirectoryPath == Path.Combine(slashRoot, "task-1"),
                "DirectoryPath is Path.Combine with trailing separator root");
            Check((string?)journal.State["name"] == "demo", "state readable via trailing separator root");
        }
        string relativeRoot = Path.GetRelativePath(Environment.CurrentDirectory, root);
        using (var journal = TaskJournal.Open(relativeRoot, "task-1"))
        {
            Check(journal.DirectoryPath == Path.Combine(relativeRoot, "task-1"),
                "DirectoryPath is Path.Combine with relative root");
            Check((string?)journal.State["name"] == "demo", "state readable via relative root");
        }
    }

    static void LockTest()
    {
        string root = Path.Combine(testRoot, "lock");
        using (var first = TaskJournal.Open(root, "t"))
        {
            var error = Throws<IOException>(() => TaskJournal.Open(root, "t"), "second open of same task");
            Check(error.Message == "taskLocked", "lock error message: " + error.Message);
            using var other = TaskJournal.Open(root, "other");
            Check(other.DirectoryPath != first.DirectoryPath, "tasks use separate directories");
        }
        using (var reopened = TaskJournal.Open(root, "t"))
        {
            Check(true, "task can be reopened after Dispose");
        }
        var journal = TaskJournal.Open(root, "t");
        journal.Dispose();
        journal.Dispose(); // idempotent
        Throws<ObjectDisposedException>(() => journal.Save(), "Save after Dispose");
        Throws<ObjectDisposedException>(() => journal.Replay("s", "r", "d"), "Replay after Dispose");
        Throws<ObjectDisposedException>(() => journal.Admit("s", "r", "d", "e"), "Admit after Dispose");
        Throws<ObjectDisposedException>(() => journal.Complete("s", "r", new JsonObject()), "Complete after Dispose");
        Throws<ObjectDisposedException>(() => _ = journal.HasPending, "HasPending after Dispose");
        Throws<ObjectDisposedException>(() => _ = journal.State, "State after Dispose");
        using (TaskJournal.Open(root, "t"))
        {
            Check(true, "lock released by Dispose");
        }
    }

    static void RequestFlowTest()
    {
        string root = Path.Combine(testRoot, "requests");
        string digest = TaskJournal.Digest(Json("{\"cmd\":\"echo hi\",\"args\":[1,2]}"));
        using (var journal = TaskJournal.Open(root, "task"))
        {
            Check(journal.Replay("tool", "req-1", digest) is null, "unknown replay null");

            journal.State["step"] = "admitted";
            journal.Admit("tool", "req-1", digest, "exec-1");
            Check(journal.HasPending, "pending after Admit");
            var pending = journal.Replay("tool", "req-1", digest);
            Check(pending is not null, "pending replay not null");
            Check(pending!.Count == 2, "pending replay has exactly status and executionId");
            Check((string?)pending["status"] == "executionUnknown", "pending replay status");
            Check((string?)pending["executionId"] == "exec-1", "pending replay executionId");

            var conflict = Throws<InvalidOperationException>(() => journal.Replay("tool", "req-1", "other"),
                "digest mismatch replay");
            Check(conflict.Message == "requestConflict", "conflict message: " + conflict.Message);

            Check(journal.Replay("other-subject", "req-1", "other") is null,
                "same request id under another subject is independent");
            journal.Admit("other-subject", "req-1", "other", "exec-2");
            Check(journal.HasPending, "two pending requests");

            journal.Admit("tool", "req-1", digest, "exec-1"); // idempotent
            var execConflict = Throws<InvalidOperationException>(
                () => journal.Admit("tool", "req-1", digest, "exec-x"), "execution id conflict");
            Check(execConflict.Message == "requestConflict", "exec conflict message");
            Throws<InvalidOperationException>(() => journal.Admit("tool", "req-1", "other", "exec-1"),
                "digest conflict admit");

            journal.State["step"] = "completed";
            journal.Complete("tool", "req-1", new JsonObject { ["exit"] = 0, ["stdout"] = "ok" });
            var receipt = journal.Replay("tool", "req-1", digest);
            Check(receipt is not null && (int?)receipt["exit"] == 0 && (string?)receipt["stdout"] == "ok",
                "completed replay returns receipt");
            Check(journal.HasPending, "other subject still pending");

            receipt!["exit"] = 99;
            Check((int?)journal.Replay("tool", "req-1", digest)!["exit"] == 0, "replay returns a clone");

            journal.Complete("tool", "req-1", new JsonObject { ["stdout"] = "ok", ["exit"] = 0 }); // idempotent
            var receiptConflict = Throws<InvalidOperationException>(
                () => journal.Complete("tool", "req-1", new JsonObject { ["exit"] = 1 }), "receipt conflict");
            Check(receiptConflict.Message == "requestConflict", "receipt conflict message");
            var unknown = Throws<InvalidOperationException>(
                () => journal.Complete("tool", "missing", new JsonObject()), "complete unknown");
            Check(unknown.Message == "requestUnknown", "unknown complete message");

            journal.Admit("tool", "req-1", digest, "exec-1"); // does not reset a completed record
            Check((int?)journal.Replay("tool", "req-1", digest)!["exit"] == 0,
                "Admit after Complete preserves the receipt");
        }
    }

    static void CommitTest()
    {
        string root = Path.Combine(testRoot, "commit");
        string d1 = TaskJournal.Digest(Json("{\"op\":\"handover\",\"to\":\"agent-2\"}"));
        string d2 = TaskJournal.Digest(Json("{\"op\":\"take\",\"artifact\":\"a1\"}"));
        using (var journal = TaskJournal.Open(root, "task"))
        {
            Check(!journal.HasPending, "new task has no pending");
            journal.State["artifact"] = "a1";
            journal.Commit("take", "op-1", d1, new JsonObject { ["status"] = "taken" });
            Check(!journal.HasPending, "Commit never leaves pending");
            var receipt = journal.Replay("take", "op-1", d1);
            Check(receipt is not null && (string?)receipt["status"] == "taken", "Commit rejects intermediate pending");
            string text = File.ReadAllText(Path.Combine(journal.DirectoryPath, "journal.json"));
            Check(!text.Contains("\"pending\"", StringComparison.Ordinal), "persisted document has no pending record");

            journal.Commit("take", "op-1", d1, new JsonObject { ["status"] = "taken" }); // idempotent
            var receiptConflict = Throws<InvalidOperationException>(
                () => journal.Commit("take", "op-1", d1, new JsonObject { ["status"] = "other" }),
                "Commit receipt conflict");
            Check(receiptConflict.Message == "requestConflict", "Commit receipt conflict message");
            var digestConflict = Throws<InvalidOperationException>(
                () => journal.Commit("take", "op-1", d2, new JsonObject { ["status"] = "taken" }),
                "Commit digest conflict");
            Check(digestConflict.Message == "requestConflict", "Commit digest conflict message");
            Check(journal.Replay("other-subject", "op-1", d2) is null, "Commit key is scoped to subject");
            Throws<ArgumentNullException>(() => journal.Commit("take", "op-null", d1, null!), "Commit null receipt");

            // Commit can also resolve an already admitted request in one write.
            journal.Admit("exec", "op-2", d2, "exec-9");
            Check(journal.HasPending, "pending after Admit");
            journal.Commit("exec", "op-2", d2, new JsonObject { ["exit"] = 0 });
            Check(!journal.HasPending, "Commit resolves pending without leftover");
            Check((int?)journal.Replay("exec", "op-2", d2)!["exit"] == 0,
                "resolved pending replay returns receipt");

            journal.State["artifact"] = "a2";
            journal.Commit("capture", "op-3", d2, new JsonObject { ["status"] = "captured", ["n"] = 1 });
        }
        using (var journal = TaskJournal.Open(root, "task"))
        {
            Check(!journal.HasPending, "no pending persisted after Commit");
            Check((string?)journal.State["artifact"] == "a2", "State atomically persisted with Commit");
            var receipt = journal.Replay("take", "op-1", d1);
            Check(receipt is not null && (string?)receipt["status"] == "taken", "Commit-only record survives reopen");
            Check((int?)journal.Replay("capture", "op-3", d2)!["n"] == 1, "second Commit persists");
            Check((int?)journal.Replay("exec", "op-2", d2)!["exit"] == 0, "resolved pending persists");
        }
    }

    static void ReconcileRestartTest()
    {
        string root = Path.Combine(testRoot, "reconcile");
        string digest = TaskJournal.Digest(Json("{\"cmd\":\"echo hi\"}"));
        using (var journal = TaskJournal.Open(root, "t"))
        {
            journal.State["phase"] = "running";
            journal.Admit("exec", "req-1", digest, "exec-1");
            journal.State["phase"] = "after-admit";
            journal.Save();
            journal.Admit("exec", "req-2", digest, "exec-2");
            journal.Complete("exec", "req-2", new JsonObject { ["exit"] = 7 });
            journal.State["phase"] = "after-complete";
            journal.Complete("exec", "req-2", new JsonObject { ["exit"] = 7 });
        }
        using (var journal = TaskJournal.Open(root, "t"))
        {
            Check((string?)journal.State["phase"] == "after-complete", "State persisted with Complete");
            Check(journal.HasPending, "pending request survives restart");
            var unknown = journal.Replay("exec", "req-1", digest);
            Check((string?)unknown!["status"] == "executionUnknown" && (string?)unknown["executionId"] == "exec-1",
                "unfinished Admit reconciles as executionUnknown");
            var done = journal.Replay("exec", "req-2", digest);
            Check((int?)done!["exit"] == 7, "completed receipt survives restart");

            journal.State["phase"] = "reconciled";
            journal.Complete("exec", "req-1", new JsonObject { ["exit"] = 0 });
            Check(!journal.HasPending, "no pending request after reconciliation");
        }
        using (var journal = TaskJournal.Open(root, "t"))
        {
            Check((string?)journal.State["phase"] == "reconciled", "State persisted with last Complete");
            Check(!journal.HasPending, "completed state persists");
            Check((int?)journal.Replay("exec", "req-1", digest)!["exit"] == 0, "reconciled receipt persists");
        }
    }

    static void InterruptedFilesTest()
    {
        string root = Path.Combine(testRoot, "interrupted");
        using (var journal = TaskJournal.Open(root, "t"))
        {
            journal.State["v"] = 1;
            journal.Save();
        }
        string directory = Path.Combine(root, "t");
        File.WriteAllText(Path.Combine(directory, "journal." + Guid.NewGuid().ToString("N") + ".tmp"), "{ broken");
        File.WriteAllText(Path.Combine(directory, "journal.json.partial"), "garbage");
        using (var journal = TaskJournal.Open(root, "t"))
        {
            Check((int?)journal.State["v"] == 1, "stale temp files are ignored");
        }

        // A corrupt document is rejected and the lock is released again.
        string corruptRoot = Path.Combine(testRoot, "corrupt");
        using (var journal = TaskJournal.Open(corruptRoot, "t"))
        {
            journal.State["v"] = 1;
            journal.Save();
        }
        string journalPath = Path.Combine(corruptRoot, "t", "journal.json");
        File.WriteAllText(journalPath, "{ not json");
        var first = Throws<InvalidDataException>(() => TaskJournal.Open(corruptRoot, "t"), "corrupt journal");
        Check(first.Message != "taskLocked", "corrupt journal is not reported as locked");
        var second = Throws<InvalidDataException>(() => TaskJournal.Open(corruptRoot, "t"),
            "corrupt journal after lock release");
        Check(second.Message != "taskLocked", "lock released after failed load");
        File.WriteAllText(journalPath, "{\"version\":1,\"taskId\":\"other\",\"state\":{},\"requests\":[]}");
        Throws<InvalidDataException>(() => TaskJournal.Open(corruptRoot, "t"), "task id mismatch journal");
        File.WriteAllText(journalPath,
            "{\"version\":1,\"taskId\":\"t\",\"state\":{},\"requests\":[{\"subject\":\"s\",\"requestId\":\"r\",\"digest\":\"d\",\"executionId\":\"e\",\"status\":\"completed\"}]}");
        Throws<InvalidDataException>(() => TaskJournal.Open(corruptRoot, "t"), "completed request without receipt");
        File.WriteAllText(journalPath, "{\"version\":1,\"taskId\":\"t\",\"state\":{},\"requests\":[]}");
        using (var journal = TaskJournal.Open(corruptRoot, "t"))
        {
            Check(journal.State.Count == 0 && !journal.HasPending, "repaired journal opens");
        }
    }

    static void DigestTest()
    {
        string a = TaskJournal.Digest(Json("{\"a\":1,\"b\":{\"x\":true,\"y\":[1,2,3]}}"));
        string b = TaskJournal.Digest(Json("{ \"b\" : { \"y\" : [1, 2, 3], \"x\" : true }, \"a\" : 1 }"));
        Check(a == b, "digest ignores whitespace and object property order");
        Check(a.Length == 64 && a.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f'), "digest is lowercase hex sha256");
        string expected = Convert.ToHexStringLower(SHA256.HashData(
            Encoding.UTF8.GetBytes("{\"a\":1,\"b\":{\"x\":true,\"y\":[1,2,3]}}")));
        Check(a == expected, "canonical form vector");

        Check(TaskJournal.Digest(Json("[1,2]")) != TaskJournal.Digest(Json("[2,1]")), "array order matters");
        Check(TaskJournal.Digest(Json("null")) != TaskJournal.Digest(Json("\"null\"")), "null differs from string");

        Check(TaskJournal.Digest(Json("1")) == TaskJournal.Digest(Json("1.0")), "1 equals 1.0");
        Check(TaskJournal.Digest(Json("100")) == TaskJournal.Digest(Json("1e2")), "100 equals 1e2");
        Check(TaskJournal.Digest(Json("100")) == TaskJournal.Digest(Json("1.0E+2")), "100 equals 1.0E+2");
        Check(TaskJournal.Digest(Json("0.1")) == TaskJournal.Digest(Json("1e-1")), "0.1 equals 1e-1");
        Check(TaskJournal.Digest(Json("1.50")) == TaskJournal.Digest(Json("1.5")), "1.50 equals 1.5");
        Check(TaskJournal.Digest(Json("-0")) == TaskJournal.Digest(Json("0")), "-0 equals 0");
        Check(TaskJournal.Digest(Json("0.000e10")) == TaskJournal.Digest(Json("0")), "zero exponent equals 0");
        Check(TaskJournal.Digest(Json("1e100")) == TaskJournal.Digest(Json("1.0e100")), "1e100 equals 1.0e100");
        Check(TaskJournal.Digest(Json("1e-100")) == TaskJournal.Digest(Json("0.1e-99")), "1e-100 equals 0.1e-99");
        Check(TaskJournal.Digest(Json("9007199254740993")) != TaskJournal.Digest(Json("9007199254740992")),
            "large integers keep full precision");
        Check(TaskJournal.Digest(Json("1234567890123456789012345678901234567890")) !=
              TaskJournal.Digest(Json("1234567890123456789012345678901234567891")), "big integers keep full precision");

        Check(TaskJournal.Digest(Json("\"\\u0061\"")) == TaskJournal.Digest(Json("\"a\"")), "string escapes normalize");
        Check(TaskJournal.Digest(Json("\"\\u00e9\"")) == TaskJournal.Digest(Json("\"é\"")), "unicode escapes normalize");
        Check(TaskJournal.Digest(Json("\"a\\nb\"")) == TaskJournal.Digest(Json("\"a\\u000ab\"")), "control escapes normalize");
        Check(TaskJournal.Digest(Json("\"a\\nb\"")) != TaskJournal.Digest(Json("\"a\\tb\"")), "different strings differ");

        Throws<ArgumentException>(() => TaskJournal.Digest(Json("{\"a\":1,\"a\":2}")), "duplicate property");
        Throws<ArgumentException>(() => TaskJournal.Digest(Json("{\"x\":{\"k\":1,\"k\":2}}")), "nested duplicate property");
        Throws<ArgumentException>(() => TaskJournal.Digest(Json("[{\"k\":1,\"k\":2}]")), "duplicate in array element");
        Throws<ArgumentException>(() => TaskJournal.Digest(default), "undefined JSON element");
    }

    static void PathProtectionTest()
    {
        string root = Path.Combine(testRoot, "paths");
        foreach (string bad in new[] { "../escape", "a/b", "a\\b", "", ".", "..", "CON", "x y", "a:b", "-x" })
            Throws<ArgumentException>(() => TaskJournal.Open(root, bad), "Open with bad id: " + bad);
        Check(!Directory.Exists(Path.Combine(testRoot, "escape")), "rejected id creates nothing outside root");
        Throws<ArgumentException>(() => TaskJournal.Open("", "task"), "empty root");
        Throws<ArgumentException>(() => TaskJournal.Open("   ", "task"), "blank root");

        Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, "file-task"), "x");
        Throws<IOException>(() => TaskJournal.Open(root, "file-task"), "task path that is a file");

        string target = Path.Combine(testRoot, "paths-target");
        Directory.CreateDirectory(target);
        File.WriteAllText(Path.Combine(target, "keep.txt"), "outside");
        string dirLink = Path.Combine(root, "link-task");
        if (TryCreateJunction(dirLink, target))
        {
            try
            {
                var error = Throws<IOException>(() => TaskJournal.Open(root, "link-task"), "junction task directory");
                Check(error.Message.Contains("link", StringComparison.Ordinal), "link rejection message");
            }
            finally
            {
                try { Directory.Delete(dirLink); } catch { }
            }
        }
        else
        {
            Skip("junction creation unavailable for task directory");
        }

        string taskDir = Path.Combine(root, "journal-link");
        Directory.CreateDirectory(taskDir);
        string journalLink = Path.Combine(taskDir, "journal.json");
        if (TryCreateJunction(journalLink, target))
        {
            try
            {
                Throws<IOException>(() => TaskJournal.Open(root, "journal-link"), "junction journal file");
            }
            finally
            {
                try { Directory.Delete(journalLink); } catch { }
            }
        }
        else
        {
            Skip("junction creation unavailable for journal file");
        }
        Check(File.Exists(Path.Combine(target, "keep.txt")), "link target untouched");
    }

    static void ThreadLockTest()
    {
        string root = Path.Combine(testRoot, "threads");
        const int count = 8;
        int acquired = 0, locked = 0, errors = 0;
        var firstError = "";
        using var barrier = new Barrier(count);
        using var release = new ManualResetEventSlim(false);
        var threads = new Thread[count];
        for (int i = 0; i < count; i++)
        {
            threads[i] = new Thread(() =>
            {
                try
                {
                    barrier.SignalAndWait();
                    try
                    {
                        using var journal = TaskJournal.Open(root, "t");
                        Interlocked.Increment(ref acquired);
                        release.Wait(10000);
                    }
                    catch (IOException e) when (e.Message == "taskLocked")
                    {
                        Interlocked.Increment(ref locked);
                    }
                }
                catch (Exception e)
                {
                    Interlocked.CompareExchange(ref firstError, e.Message, "");
                    Interlocked.Increment(ref errors);
                }
            });
            threads[i].Start();
        }
        var watch = Stopwatch.StartNew();
        while (Volatile.Read(ref acquired) + Volatile.Read(ref locked) + Volatile.Read(ref errors) < count &&
               watch.ElapsedMilliseconds < 10000)
            Thread.Sleep(10);
        release.Set();
        foreach (var thread in threads)
        {
            Check(thread.Join(10000), "thread finishes");
        }
        Check(errors == 0, "no unexpected thread errors: " + firstError);
        Check(acquired == 1 && locked == count - 1, $"exactly one lock winner (acquired={acquired}, locked={locked})");
    }

    static void ThreadInstanceTest()
    {
        string root = Path.Combine(testRoot, "parallel");
        const int writers = 4, perWriter = 5;
        using (var journal = TaskJournal.Open(root, "shared"))
        {
            var errors = new ConcurrentBag<string>();
            var threads = new Thread[writers];
            for (int i = 0; i < writers; i++)
            {
                int writer = i;
                threads[i] = new Thread(() =>
                {
                    try
                    {
                        for (int k = 0; k < perWriter; k++)
                        {
                            string requestId = $"r-{writer}-{k}";
                            string digest = TaskJournal.Digest(JsonSerializer.SerializeToElement(new { writer, k }));
                            journal.Admit("s", requestId, digest, "e-" + requestId);
                            var pending = journal.Replay("s", requestId, digest);
                            Check(pending is not null && (string?)pending["status"] == "executionUnknown",
                                "concurrent pending replay");
                            journal.Complete("s", requestId, new JsonObject { ["writer"] = writer, ["k"] = k });
                        }
                    }
                    catch (Exception e)
                    {
                        errors.Add(e.Message);
                    }
                });
                threads[i].Start();
            }
            foreach (var thread in threads)
                Check(thread.Join(20000), "writer thread finishes");
            Check(errors.IsEmpty, "no concurrent instance errors: " + string.Join("; ", errors));
            Check(!journal.HasPending, "no pending requests after concurrent completes");
        }
        using (var journal = TaskJournal.Open(root, "shared"))
        {
            Check(!journal.HasPending, "persisted state has no pending requests");
            for (int i = 0; i < writers; i++)
            {
                for (int k = 0; k < perWriter; k++)
                {
                    string requestId = $"r-{i}-{k}";
                    string digest = TaskJournal.Digest(JsonSerializer.SerializeToElement(new { writer = i, k }));
                    var receipt = journal.Replay("s", requestId, digest);
                    Check(receipt is not null && (int?)receipt["writer"] == i && (int?)receipt["k"] == k,
                        "parallel receipt " + requestId);
                }
            }
        }
    }

    static void CrossProcessLockTest()
    {
        string root = Path.Combine(testRoot, "cross-lock");
        using (var journal = TaskJournal.Open(root, "t"))
        {
            var probe = RunSelf("--probe", root, "t");
            Check(probe.ExitCode == 3 && probe.Stdout.Trim() == "locked",
                $"child sees lock (exit={probe.ExitCode}, out={probe.Stdout.Trim()}, err={probe.Stderr.Trim()})");
        }
        var after = RunSelf("--probe", root, "t");
        Check(after.ExitCode == 0 && after.Stdout.Trim() == "acquired",
            $"child acquires after Dispose (exit={after.ExitCode}, out={after.Stdout.Trim()}, err={after.Stderr.Trim()})");

        string ready = Path.Combine(testRoot, "hold-ready-" + Guid.NewGuid().ToString("N"));
        string release = ready + ".release";
        using var child = StartSelf("--hold", root, "t", ready, release);
        try
        {
            Check(WaitForFile(ready, 15000), "holding child becomes ready");
            var error = Throws<IOException>(() => TaskJournal.Open(root, "t"), "open while child holds lock");
            Check(error.Message == "taskLocked", "cross process lock message: " + error.Message);
        }
        finally
        {
            File.WriteAllText(release, "go");
            Check(child.WaitForExit(15000), "holding child exits");
            if (!child.HasExited) child.Kill(true);
        }
        Check(child.ExitCode == 0, "holding child exit code: " + child.ExitCode + " " + child.StandardError.ReadToEnd());
        using (TaskJournal.Open(root, "t"))
        {
            Check(true, "lock released after holding child exits");
        }
    }

    static void CrossProcessInterruptTest()
    {
        string root = Path.Combine(testRoot, "cross-admit");
        string digest = TaskJournal.Digest(Json("{\"cmd\":\"ls\"}"));
        var result = RunSelf("--admit", root, "t", "exec", "req-1", digest, "exec-1");
        Check(result.ExitCode == 0,
            $"child admit exit={result.ExitCode}, out={result.Stdout.Trim()}, err={result.Stderr.Trim()}");
        using (var journal = TaskJournal.Open(root, "t"))
        {
            Check((string?)journal.State["child"] == "yes", "child State persisted with Admit");
            Check(journal.HasPending, "child pending request persists");
            var pending = journal.Replay("exec", "req-1", digest);
            Check(pending is not null && (string?)pending["status"] == "executionUnknown" &&
                  (string?)pending["executionId"] == "exec-1", "cross process interrupted Admit");
            journal.Complete("exec", "req-1", new JsonObject { ["exit"] = 0 });
            Check(!journal.HasPending, "reconciled after Complete");
        }
        using (var journal = TaskJournal.Open(root, "t"))
        {
            Check(!journal.HasPending, "reconciliation persisted");
            Check((int?)journal.Replay("exec", "req-1", digest)!["exit"] == 0, "receipt persisted");
        }
    }

    // --- child processes -------------------------------------------------

    static int Probe(string[] args)
    {
        if (args.Length != 3) return 2;
        try
        {
            using var journal = TaskJournal.Open(args[1], args[2]);
            Console.WriteLine("acquired");
            return 0;
        }
        catch (IOException e) when (e.Message == "taskLocked")
        {
            Console.WriteLine("locked");
            return 3;
        }
        catch (Exception e)
        {
            Console.Error.WriteLine(e);
            return 1;
        }
    }

    static int Hold(string[] args)
    {
        if (args.Length != 5) return 2;
        string root = args[1], taskId = args[2], ready = args[3], release = args[4];
        try
        {
            using var journal = TaskJournal.Open(root, taskId);
            File.WriteAllText(ready, "ready");
            var watch = Stopwatch.StartNew();
            while (!File.Exists(release) && watch.ElapsedMilliseconds < 30000) Thread.Sleep(20);
            return 0;
        }
        catch (Exception e)
        {
            Console.Error.WriteLine(e);
            return 1;
        }
    }

    static int AdmitChild(string[] args)
    {
        if (args.Length != 7) return 2;
        try
        {
            using var journal = TaskJournal.Open(args[1], args[2]);
            journal.State["child"] = "yes";
            journal.Admit(args[3], args[4], args[5], args[6]);
            return 0; // exits without Complete: simulates an interrupted execution
        }
        catch (Exception e)
        {
            Console.Error.WriteLine(e);
            return 1;
        }
    }

    // --- helpers ---------------------------------------------------------

    static Process StartSelf(params string[] arguments)
    {
        string process = Environment.ProcessPath ?? throw new Exception("missing process path");
        var info = new ProcessStartInfo
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        if (string.Equals(Path.GetFileNameWithoutExtension(process), "dotnet", StringComparison.OrdinalIgnoreCase))
        {
            info.FileName = process;
            info.ArgumentList.Add(Assembly.GetEntryAssembly()!.Location);
        }
        else
        {
            info.FileName = process;
        }
        foreach (string argument in arguments) info.ArgumentList.Add(argument);
        return Process.Start(info) ?? throw new Exception("failed to start child process");
    }

    static (int ExitCode, string Stdout, string Stderr) RunSelf(params string[] arguments)
    {
        using var child = StartSelf(arguments);
        string stdout = child.StandardOutput.ReadToEnd();
        string stderr = child.StandardError.ReadToEnd();
        Check(child.WaitForExit(30000), "child process timed out");
        return (child.ExitCode, stdout, stderr);
    }

    static bool WaitForFile(string path, int timeoutMs)
    {
        var watch = Stopwatch.StartNew();
        while (watch.ElapsedMilliseconds < timeoutMs)
        {
            if (File.Exists(path)) return true;
            Thread.Sleep(20);
        }
        return File.Exists(path);
    }

    static bool TryCreateJunction(string link, string target)
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            var info = new ProcessStartInfo
            {
                FileName = "cmd.exe",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };
            info.ArgumentList.Add("/c");
            info.ArgumentList.Add("mklink");
            info.ArgumentList.Add("/J");
            info.ArgumentList.Add(link);
            info.ArgumentList.Add(target);
            using var process = Process.Start(info);
            if (process is null) return false;
            process.StandardOutput.ReadToEnd();
            process.StandardError.ReadToEnd();
            process.WaitForExit(10000);
            return process.ExitCode == 0 && Directory.Exists(link);
        }
        catch
        {
            return false;
        }
    }

    static void TryDelete(string path)
    {
        for (int attempt = 0; attempt < 6; attempt++)
        {
            try
            {
                if (!Directory.Exists(path)) return;
                Directory.Delete(path, true);
                return;
            }
            catch
            {
                Thread.Sleep(50 * (attempt + 1));
            }
        }
    }
}
