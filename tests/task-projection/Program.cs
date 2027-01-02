// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Tasks.Projection.Tests;

WireTests.Run();
ManifestTests.Run();
FuseLifecycleTests.Run();
ObjectTests.Run();
GenerationTests.Run();
ReadSetTests.Run();
PredictionTests.Run();
LargeTreeTests.Run();
HostIsolationTests.Run();
return TestRunner.Summary();
