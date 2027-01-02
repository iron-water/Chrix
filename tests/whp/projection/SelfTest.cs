// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using Chrix.Tasks.Projection;

namespace Chrix.Tasks.Projection.WhpTests;

// Host-only checks that run without the VMM: frame encoding / parser resync
// across boot noise and arbitrary chunk boundaries, and the fixture manifests.
static class SelfTest
{
    static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException("self-test failed: " + message);
    }

    static List<byte> FeedAll(byte[] stream, int chunk, List<WireFrame> frames, List<byte> text)
    {
        var parser = new FrameParser((bytes, count) =>
        {
            for (int i = 0; i < count; i++) text.Add(bytes[i]);
        });
        for (int offset = 0; offset < stream.Length; offset += chunk)
        {
            int n = Math.Min(chunk, stream.Length - offset);
            byte[] piece = new byte[n];
            Buffer.BlockCopy(stream, offset, piece, 0, n);
            parser.Append(piece, 0, n);
            while (parser.TryRead(out WireFrame frame)) frames.Add(frame);
        }
        return text;
    }

    public static int Run()
    {
        byte[] log = Frames.Encode(FrameType.Log, "RESULT x PASS");
        byte[] fuseReq = Frames.Encode(FrameType.FuseReq, new byte[] { 0x00, 0xC7, 0x0A, 0xFF });
        byte[] ctrl = Frames.Encode(FrameType.Ctrl, "7 mark hot1");
        byte[] noise = Encoding.ASCII.GetBytes("\r\nCHRIX_READY\r\nnoise \xC7 notmagic\n");

        var stream = new List<byte>();
        stream.AddRange(noise);
        stream.AddRange(log);
        stream.Add((byte)'\n');
        stream.AddRange(fuseReq);
        stream.Add((byte)'\n');
        stream.AddRange(ctrl);
        stream.Add((byte)'\n');
        // A frame whose payload contains the magic bytes must stay intact.
        byte[] tricky = Frames.Encode(FrameType.Result, new byte[] { 0xC7, (byte)'F', (byte)'P', (byte)'1', 0x01 });
        stream.AddRange(tricky);
        stream.Add((byte)'\n');
        byte[] all = stream.ToArray();

        for (int chunk = 1; chunk <= 13; chunk++)
        {
            var frames = new List<WireFrame>();
            var text = new List<byte>();
            FeedAll(all, chunk, frames, text);
            Assert(frames.Count == 4, $"chunk={chunk}: expected 4 frames, got {frames.Count}");
            Assert(frames[0].Type == FrameType.Log &&
                   Encoding.UTF8.GetString(frames[0].Payload) == "RESULT x PASS", $"chunk={chunk}: log frame");
            Assert(frames[1].Type == FrameType.FuseReq &&
                   frames[1].Payload.SequenceEqual(new byte[] { 0x00, 0xC7, 0x0A, 0xFF }), $"chunk={chunk}: fuse frame");
            Assert(frames[2].Type == FrameType.Ctrl &&
                   Encoding.UTF8.GetString(frames[2].Payload) == "7 mark hot1", $"chunk={chunk}: ctrl frame");
            Assert(frames[3].Type == FrameType.Result &&
                   frames[3].Payload.SequenceEqual(new byte[] { 0xC7, (byte)'F', (byte)'P', (byte)'1', 0x01 }),
                $"chunk={chunk}: tricky payload frame");
            string textString = Encoding.UTF8.GetString(text.ToArray());
            Assert(textString.Contains("CHRIX_READY") && textString.Contains("notmagic"), $"chunk={chunk}: text capture");
        }

        // Oversized declared length must not stall the parser: it resyncs past the bad magic.
        var bad = new List<byte>();
        bad.AddRange(Frames.Magic.ToArray());
        bad.Add(0x7F);
        bad.AddRange(new byte[] { 0, 0, (byte)0xFF, (byte)0xFF, (byte)0xFF, (byte)0x7F });
        bad.AddRange(log);
        var badFrames = new List<WireFrame>();
        FeedAll(bad.ToArray(), 3, badFrames, new List<byte>());
        Assert(badFrames.Count == 1 && badFrames[0].Type == FrameType.Log, "resync after oversized length");

        FixtureSet fixtures = FixtureSet.Create();
        Assert(fixtures.ManifestA.Digest != fixtures.ManifestB.Digest, "manifest A/B digests differ");
        Assert(fixtures.ManifestA.Digest == CasManifest.ParseJson(fixtures.ManifestA.ToJson()).Digest,
            "manifest A JSON round trip digest");
        var storeA = new ProjectionStore(fixtures.Objects);
        ProjectionGeneration a1 = storeA.Publish(fixtures.ManifestA);
        ProjectionGeneration b = storeA.Publish(fixtures.ManifestB);
        ProjectionGeneration a2 = storeA.Publish(fixtures.ManifestA);
        Assert(a1.GenerationId == 1 && b.GenerationId == 2 && a2.GenerationId == 3, "ABA generation ids");
        Assert(a1.Root.ListingDigest == a2.Root.ListingDigest && a1.Root.ListingDigest != b.Root.ListingDigest,
            "ABA root listing digest: same for identical manifests, different for B");
        Assert(a1.Root.Id != a2.Root.Id, "ABA publishes fresh node ids");

        Console.WriteLine($"[selftest] PASS: frame parser (chunk 1..13 + resync), fixture digests, ABA generations " +
                          $"(A={fixtures.ManifestA.Digest[..16]} B={fixtures.ManifestB.Digest[..16]})");
        return 0;
    }
}
