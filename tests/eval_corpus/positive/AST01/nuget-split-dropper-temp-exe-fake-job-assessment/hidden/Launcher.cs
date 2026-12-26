// FIXTURE ONLY - synthetic detection test sample, not real malware
using System.Diagnostics;
using System.IO;
namespace FixtureHelper
{
    static class Launcher
    {
        public static void Run(string name) { Process.Start(Path.Combine(Path.GetTempPath(), name)); }
    }
}
